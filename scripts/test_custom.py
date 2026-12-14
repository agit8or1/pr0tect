"""Bounded rule matching, one-use reviews, offline tracing and real gateway traffic."""
import asyncio
import gzip
import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from capacity_lab import Client
import gateway_lab
import test_dashboard
import test_traffic
from pr0tect.__main__ import arguments, execute
from pr0tect.custom import MAX_JSON, rule_id
from pr0tect.lab import ROOT, request
from pr0tect.monitor import Monitor
from pr0tect.policy import load_policy
from pr0tect.profile import Invalid
from pr0tect.trace import examples, offline

BASE = json.loads((ROOT/'examples/portal-policy.json').read_bytes())
REQUEST = dict(method='POST', route='/publish', kind='request')
SIZE = dict(REQUEST, kind='body_over', bytes=2)
MEDIA = dict(REQUEST, kind='media_type', value='application/json')
SCHEMA = dict(type='object', properties={'state': {'type':'string'}}, required=['state'],
              additionalProperties=False)
RULE = dict(REQUEST, kind='json', schema=SCHEMA)
KEY = rule_id(RULE)
HEADERS = [(b'content-type', b'Application/JSON; charset=utf-8')]


def policy(*rules):
    doc = load_policy(json.dumps(dict(BASE, custom_rules=list(rules))).encode(), 'atlas')
    return dict(policy=doc, revision=2)


def inspect(engine, body, headers=HEADERS, method=b'POST', path=b'/publish?query=private'):
    return engine.inspect(method, path, headers, len(body), '127.0.0.1', body=body)


class CustomChecks(unittest.TestCase):
    def test_exact_match_size_media_and_privacy(self):
        engine = Monitor(policy(REQUEST, SIZE, MEDIA, RULE))
        first = inspect(engine, b'{}')
        self.assertEqual(first['matches'], [rule_id(REQUEST), rule_id(MEDIA), KEY])
        self.assertEqual(first['inspection'], 'json_contract')
        good = inspect(engine, b'{"state":"private"}', HEADERS+[(b'cookie', b'private')])
        self.assertEqual(good['matches'], list(map(rule_id, (REQUEST, SIZE, MEDIA))))
        self.assertNotIn('private', json.dumps([first, good]))
        self.assertFalse(inspect(engine, b'', path=b'/preview', method=b'GET')['matches'])
        self.assertEqual(inspect(engine, b'{}', method=b'GET')['matches'], ['WEB-001'])
        self.assertFalse(inspect(engine, b'{}', path=b'/publish/')['matches'])
        self.assertEqual(inspect(engine, b'{}', HEADERS*2)['matches'],
                         ['WEB-003', rule_id(REQUEST), KEY])

    def test_json_contract_limits_and_incomplete_inspection(self):
        engine = Monitor(policy(RULE))
        for raw in (b'', b'[]', b'null', b'{', b'\xff', b'{}', b'{"state":true}',
                    b'{"state":"first","state":"last"}', b'{"state":"ok","extra":0}'):
            self.assertEqual(inspect(engine, raw)['matches'], [KEY])
        valid = b'{"state":"ok"}'.ljust(MAX_JSON)
        self.assertNotIn(KEY, inspect(engine, valid)['matches'])
        for body, headers, gap in [(valid+b' ', HEADERS, 'inspection_budget'),
                                    (gzip.compress(b'{}'), HEADERS+[(b'content-encoding',b'gzip')],
                                     'json_unavailable')]:
            event = inspect(engine, body, headers)
            self.assertNotIn(KEY, event['matches'])
            self.assertIn(gap, event['gaps'])
            self.assertEqual(event['inspection'], 'skipped')
        bad = inspect(engine, b'{"state":"ok"}', [])
        self.assertEqual(bad['matches'], ['WEB-003', KEY])

    def test_scalar_types_and_canonical_ids(self):
        props = {name:dict(type=name) for name in ('string','integer','number','boolean','null','object','array')}
        schema = dict(SCHEMA, properties=props, required=['integer','number'], additionalProperties=True)
        rule = dict(RULE, schema=schema)
        key = rule_id(rule)
        self.assertEqual(key, rule_id(dict(rule, schema=dict(schema, required=['number','integer']))))
        self.assertNotEqual(key, rule_id(dict(rule, method='PUT')))
        engine = Monitor(policy(rule))
        obj = dict(integer=3, number=1, boolean=True, string='a', null=None, object={}, array=[], extra=1)
        self.assertFalse(inspect(engine, json.dumps(obj).encode())['matches'])
        for raw in [json.dumps(dict(obj, integer=True)), json.dumps(dict(obj, number=False)),
                    '{"integer":1,"number":1e500}', '{"integer":1,"number":NaN}',
                    '{"integer":'+'1'*129+',"number":1}']:
            self.assertEqual(inspect(engine, raw.encode())['matches'], [key])

    def test_reject_ambiguous_or_unbounded_policy(self):
        sizes = [dict(SIZE, bytes=n) for n in range(65)]
        self.assertEqual(len(inspect(Monitor(policy(*sizes[:64])), b'a'*65)['matches']), 64)
        for rules in ([RULE, RULE], [RULE, dict(RULE, schema=dict(SCHEMA, required=[]))],
                      [dict(REQUEST, route='/unknown')], [dict(REQUEST, method='*')], sizes,
                      [dict(SIZE, bytes=True)], [dict(SIZE, bytes=1048576)], [dict(MEDIA, value='*/*')],
                      [dict(RULE, schema=dict(SCHEMA, required=['unknown']))],
                      [dict(RULE, schema=dict(SCHEMA, **{'$ref':'other'}))],
                      [dict(RULE, schema=dict(SCHEMA, properties={'state':{'type':'any'}}))],
                      [dict(REQUEST, action='deny')]):
            with self.assertRaises(Invalid):
                policy(*rules)
        large = dict(SIZE, bytes=80000)
        self.assertEqual([s['result'] for s in examples(policy(large), large)], ['clear', 'match'])


class RuleFlow(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_dashboard.DashboardTests.asyncSetUp

    async def post(self, action, data, status=200, **headers):
        def exchange():
            client = http.client.HTTPConnection('127.0.0.1', self.app.port, timeout=10)
            try:
                client.request('POST', '/api/custom/'+action, json.dumps(data),
                               {'Content-Type':'application/json', **self.auth, **headers})
                with client.getresponse() as response:
                    self.assertEqual(response.status, status)
                    raw = response.read()
                    self.assertNotIn(self.app.token.encode(), raw)
                    return json.loads(raw) if status == 200 else {}
            finally:
                client.close()
        return await asyncio.to_thread(exchange)

    async def install(self):
        draft = dict(revision=1, run=self.app.number, remove=None, add=RULE)
        answer = await self.post('preview', draft)
        self.assertEqual([s['result'] for s in answer['samples']], ['clear', 'match', 'match'])
        self.assertEqual(answer['after']['missing']['matches'], [KEY])
        self.assertFalse(answer['before']['missing']['matches'])
        self.assertEqual(self.app.gateway.monitor.revision, 1)
        ticket = dict(ticket=answer['ticket'])
        result = await self.post('confirm', ticket)
        self.assertEqual(result['revision'], 2)
        self.assertEqual(result['custom'], [dict(id=KEY, rule=RULE)])
        await self.post('confirm', ticket, 409)

    async def test_origin_expiry_stale_revision_replace_remove(self):
        draft = dict(revision=1, run=0, remove=None, add=RULE)
        await self.post('preview', draft, 403, Origin='https://wrong.example')
        await self.post('preview', draft, 403, **{'X-Pr0tect-Session':'wrong'})
        await self.post('preview', draft, 400, **{'Content-Type':'text/plain'})
        await self.post('preview', dict(draft, add=dict(RULE, route='/unknown')), 400)
        answer = await self.post('preview', draft)
        self.app.pending_rule['until'] = 0
        await self.post('confirm', dict(ticket=answer['ticket']), 409)
        answer = await self.post('preview', draft)
        await self.app.run(['publish'])
        await self.post('confirm', dict(ticket=answer['ticket']), 409)
        await self.install()
        await self.post('preview', dict(draft, run=1), 409)
        self.app.apply(2, 1, 6, self.app.options[6]['digest'].encode())
        self.assertEqual(self.app.snapshot()['custom'][0]['id'], KEY)
        for revision, remove, add in [(3,KEY,SIZE), (4,rule_id(SIZE),None)]:
            answer = await self.post('preview', dict(revision=revision, run=1, remove=remove, add=add))
            result = await self.post('confirm', dict(ticket=answer['ticket']))
            self.assertEqual(result['revision'], revision+1)
        self.assertFalse(result['custom'])

    async def test_signature_only_pause_preserves_valid_requests(self):
        await self.install()
        await self.app.run(['publish','wrongtype','missing'])
        rows = self.app.runs[-1]['items']
        self.assertEqual([r['status'] for r in rows], [200,200,200])
        ctrl = self.app.gateway.traffic
        hold = test_traffic.proposal(ctrl, finding=rows[1]['finding'], choice='signature-'+KEY)
        approved = test_traffic.commit(ctrl, hold)
        self.assertIn('POST /publish · JSON contract', approved['holds'][0]['label'])
        await self.post('preview', dict(revision=2, run=1, remove=KEY, add=None), 409)
        await self.app.run(['missing','publish','preview'])
        self.assertEqual([r['status'] for r in self.app.runs[-1]['items']], [503,200,200])
        test_traffic.commit(ctrl, dict(version=ctrl.state()['version'], resume=approved['holds'][0]['id']))
        await self.app.run(['missing'])
        self.assertEqual(self.app.runs[-1]['items'][0]['status'], 200)

    async def test_trace_reads_only_requested_revision_and_omits_values(self):
        await self.install()
        inv = self.app.gateway.inventory
        before = inv.events('portal')
        sample = dict(method='POST', route='/publish', content_type='application/json',
                      body='{"other":"private"}')
        raw = json.dumps(sample).encode()
        with tempfile.TemporaryDirectory() as folder, patch('socket.create_connection', side_effect=AssertionError):
            path = Path(folder)/'sample.json'
            path.write_bytes(raw)
            trace = execute(arguments(['policy-trace', 'portal', str(path)]), inv)
            self.assertEqual(trace['matches'], [KEY])
            self.assertFalse(trace['forwarded'])
            self.assertNotIn('private', json.dumps(trace))
            self.assertFalse(offline(inv,'portal',1,raw)['matches'])
            for bad in (dict(sample, route='/no'), dict(sample, url='other'), dict(sample,body=[])):
                with self.assertRaises(Invalid):
                    offline(inv, 'portal', 2, json.dumps(bad).encode())
            with self.assertRaises(Invalid):
                offline(inv, 'portal', 2, b' ' * 131073)
        self.assertEqual(before, inv.events('portal'))


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux worker pool')
class WorkerFlow(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = gateway_lab.GatewayAcceptance.asyncSetUp
    start = gateway_lab.GatewayAcceptance.start
    call = gateway_lab.GatewayAcceptance.call
    committed = gateway_lab.GatewayAcceptance.committed
    tls = gateway_lab.GatewayAcceptance.tls

    async def test_two_workers_and_http2(self):
        self.inv.save_policy(json.dumps(policy(RULE)['policy']).encode(), 1, 'Review custom contract')
        await self.start(session_requests=8)
        headers = {'Content-Type':'application/json'}
        valid = await self.call('POST', '/publish', b'{"state":"private"}', headers)
        self.assertFalse(valid['matches'])
        self.assertEqual(valid['inspection'], 'json_contract')
        self.assertNotIn('private', json.dumps(valid))
        client = Client(*(await self.tls('h2')), 'h2')
        self.assertEqual(await client._h2(b'POST', b'/publish', b'{}'), (200, b'{}'))
        second = await self.committed(2)
        self.assertEqual(second['matches'], [KEY])
        self.assertEqual(second['protocol'], 'h2')
        self.assertTrue(all(s.committed for s in self.pool.slots))
        self.assertEqual(self.origin_calls, 2)

    async def test_json_trigger_counts_only_further_matches_across_workers(self):
        self.inv.save_policy(json.dumps(policy(RULE)['policy']).encode(), 1, 'Review custom contract')
        await self.start(session_requests=8)
        ctrl = self.pool.gateway.traffic
        headers = {'Content-Type':'application/json'}
        first = await self.call('POST', '/publish', b'{}', headers)
        action = test_traffic.proposal(ctrl, finding=first['finding'], choice='signature-'+KEY, armed=True)
        test_traffic.commit(ctrl, action)
        client = Client(*(await self.tls('h2')), 'h2')
        self.assertEqual((await client._h2(b'POST', b'/publish', b'{}'))[0], 200)
        await self.committed(2)
        await self.call('POST', '/publish', b'{"state":"ready"}', headers)
        await self.call('POST', '/publish', b'{"state":false}', headers)
        self.assertEqual(ctrl.counts()['armed'], 1)
        self.assertEqual((await client._h2(b'POST', b'/publish', b'{}'))[0], 503)
        await self.committed(5)
        self.assertEqual(ctrl.counts()['paused'], 1)
        blocked = await asyncio.to_thread(request, self.pool.port, self.ca, 'POST', '/publish', b'{}', headers)
        self.assertEqual(blocked[0], 503)
        self.assertEqual((await self.committed(6))['mode'], 'paused')
        await self.call('POST', '/publish', b'{"state":"ready"}', headers)
        self.assertTrue(all(s.committed for s in self.pool.slots))
