"""Exercise local emergency response over the real operator and HTTPS listeners."""
import asyncio
from datetime import timedelta
import http.client
import json
import sqlite3
import sys
import unittest
from unittest.mock import patch

from capacity_lab import Client
import gateway_lab
import test_dashboard
from pr0tect.lab import HOST, ROOT, request
from pr0tect.monitor import Monitor
from pr0tect.profile import Invalid
from pr0tect.response import issue
from pr0tect.store import utcnow
from pr0tect.traffic import REASONS, Traffic


def proposal(ctrl, **fields):
    data = dict(version=ctrl.state()['version'], reason=REASONS[0], choice='service', minutes=5)
    return {**data, **fields}


def commit(ctrl, data):
    change = ctrl.preview('admin', **data)
    return ctrl.confirm('admin', ticket=change['ticket'], hostname=HOST)


class ResponseTests(unittest.IsolatedAsyncioTestCase):
    call = test_dashboard.DashboardTests.call

    async def asyncSetUp(self):
        await test_dashboard.DashboardTests.asyncSetUp(self)
        self.gateway = self.app.gateway
        self.c = self.gateway.traffic
        self.inv = self.c.inv

    async def send(self, method='GET', path='/preview', **headers):
        result = await asyncio.to_thread(request, self.gateway.port, self.gateway.tls.public_root,
                                         method, path, None, headers)
        return result[0]

    async def post(self, action, token='', origin=None, status=200, **payload):
        def exchange():
            client = http.client.HTTPConnection('127.0.0.1', self.app.port, timeout=8)
            try:
                client.request('POST', '/api/response/'+action, json.dumps(payload), {
                    'Content-Type':'application/json', 'Origin':origin or self.app.url,
                    'X-Pr0tect-Session':token})
                with client.getresponse() as reply:
                    self.assertEqual(reply.status, status)
                    data = reply.read()
                    return json.loads(data) if reply.status == 200 else {}
            finally:
                client.close()
        return await asyncio.to_thread(exchange)

    async def test_review_link_is_inert_and_login_is_one_use(self):
        await self.app.run(['method'])
        finding = self.c.state()['alerts'][0]['id']
        code = issue(self.inv, 'portal')
        status, headers, html = await self.call('/response')
        self.assertEqual(status, 200)
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        for field in ('@@', self.app.token, code, finding, HOST):
            self.assertNotIn(field.encode(), html)
        self.assertEqual((await self.call('/api/response/confirm'))[0], 404)
        self.assertFalse(self.c.holds)
        await self.post('state', self.app.token, status=403)
        await self.post('login', origin='https://other.invalid', code=code, status=403)
        token = (await self.post('login', code=code))['session']
        await self.post('login', code=code, status=403)
        data = proposal(self.c, finding=finding, choice='type')
        pending = await self.post('preview', token, **data)
        self.assertEqual(pending['label'], 'POST /preview')
        self.assertEqual(await self.send('POST'), 200)
        valid = dict(ticket=pending['ticket'], hostname=HOST)
        await self.post('confirm', token, origin='https://other.invalid', status=403, **valid)
        await self.post('confirm', token, hostname='wrong', ticket=pending['ticket'], status=409)
        await self.post('confirm', token, status=409, **valid)
        valid['ticket'] = (await self.post('preview', token, **data))['ticket']
        result = await self.post('confirm', token, **valid)
        self.assertEqual(len(result['holds']), 1)
        await self.post('confirm', token, status=409, **valid)
        self.assertEqual(await self.send(), 200)
        self.assertEqual(await self.send('POST', '/publish'), 200)
        self.assertEqual(await self.send('POST', '/preview?ignored=yes'), 503)
        await self.app.run(['method','publish'])
        self.assertEqual([r['paused'] for r in self.app.runs[-1]['items']], [True,False])
        await self.post('logout', token)
        await self.post('state', token, status=403)

    async def test_timers_replay_scope_permissions_and_audit_failure(self):
        await self.app.run(['method'])
        key = self.c.state()['alerts'][0]['id']
        base = proposal(self.c, finding=key, choice='signature-WEB-001')
        for bad in (dict(choice='signature-WEB-003'), dict(minutes=0), dict(minutes=True),
                    dict(finding='0'*24), dict(choice='service', armed=True), dict(version=[99]),
                    dict(reason='private data'), dict(armed='yes'), dict(choice='raw')):
            with self.assertRaises(Invalid):
                self.c.preview('admin', **{**base, **bad})
        ticket = self.c.preview('admin', **base)['ticket']
        with self.assertRaises(Invalid):
            self.c.confirm('other', ticket=ticket, hostname=HOST)
        ticket = self.c.preview('admin', **base)['ticket']
        with patch.object(self.inv, '_event', side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.Error):
                commit(self.c, base)
        self.assertFalse(self.c.holds)
        state = commit(self.c, base)
        with self.assertRaises(Invalid):
            self.c.confirm('admin', ticket=ticket, hostname=HOST)
        self.assertEqual(await self.send('GET', '/publish'), 503)
        self.assertEqual(await self.send('POST', '/publish'), 200)
        self.assertEqual(await self.send(), 200)
        self.assertEqual(state['history'][0]['action'], 'pause')
        self.c.clock = lambda: utcnow()+timedelta(minutes=6)
        self.assertEqual(await self.send('POST'), 200)
        self.assertEqual(self.c.state()['history'][0]['action'], 'expire')
        self.c.alerts[key]['until'] = 0
        with self.assertRaises(Invalid):
            self.c.preview('admin', **proposal(self.c, choice='type', finding=key))
        with self.inv._db:
            self.inv._db.execute("UPDATE operators SET role='viewer',seed=NULL")
        with self.assertRaises(Invalid):
            self.c.state()
        with self.assertRaises(Invalid):
            issue(self.inv, 'portal')

    async def test_source_is_scoped_and_redacted(self):
        doc = json.loads((ROOT/'examples/source-policy.json').read_bytes())
        doc['sources']['trusted_proxies'] = ['127.0.0.1/32']
        self.gateway.monitor = Monitor(dict(policy=doc, revision=2))
        async def client(address, method='GET'):
            return await self.send(method, **{'X-Forwarded-For':address})
        self.assertEqual(await client('unknown', 'POST'), 200)
        self.assertNotIn('source', [c['id'] for c in self.c.state()['alerts'][0]['choices']])
        self.assertEqual(await client('192.0.2.23', 'POST'), 200)
        key = self.c.state()['alerts'][0]['id']
        result = commit(self.c, proposal(self.c, finding=key, choice='source'))
        self.assertEqual(await client('192.0.2.23'), 503)
        self.assertEqual(await client('192.0.2.24'), 200)
        self.assertNotIn('192.0.2.23', json.dumps([result, self.inv.events('portal')]))
        self.assertNotIn('_source_tag', json.dumps(self.inv.events('portal')))
        self.assertNotIn('target', result['holds'][0])
        self.assertNotIn(self.c.holds[result['holds'][0]['id']]['target'], json.dumps(result))

    async def test_opt_in_trigger_counts_detections_only_and_can_be_cancelled(self):
        for _ in range(4):
            self.assertEqual(await self.send('POST'), 200)
        key = self.c.state()['alerts'][0]['id']
        def arm():
            return commit(self.c, proposal(self.c, finding=key, choice='source', armed=True))
        active = arm()
        cancelled = commit(self.c, dict(version=active['version'],resume=active['holds'][0]['id']))
        self.assertEqual(cancelled['history'][0]['action'], 'cancel')
        active = arm()
        self.assertTrue(active['holds'][0]['armed'])
        for _ in range(4):
            self.assertEqual(await self.send(), 200)
        self.assertEqual(await self.send('POST'), 200)
        self.c.hits[active['holds'][0]['id']][0] -= 61
        for _ in range(2):
            self.assertEqual(await self.send('POST'), 200)
        self.assertEqual(await self.send('POST'), 503)
        self.assertEqual(await self.send(), 503)
        self.assertEqual(self.c.state()['history'][0]['action'], 'trigger')
        self.c.clock = lambda: utcnow()+timedelta(minutes=6)
        self.assertFalse(self.c.state()['holds'])
        self.assertEqual(await self.send(), 200)

    async def test_change_while_opening_origin_only_stops_matching_requests(self):
        await self.app.run(['method'])
        key = self.c.state()['alerts'][0]['id']
        # Simulate the operator confirming while two requests await origin TLS.
        from types import SimpleNamespace
        from pr0tect.transport import Refused
        message = SimpleNamespace(head=SimpleNamespace(headers=[]))
        async def admit(method):
            return await self.gateway.inbound(message, '127.0.0.1', {
                'method':method, 'route':'/preview', 'matches':[]})
        first, second = await admit('GET'), await admit('POST')
        commit(self.c, proposal(self.c, finding=key, choice='type'))
        await first()
        with self.assertRaises(Refused) as rejected:
            await second()
        self.assertEqual(rejected.exception.status, 503)

    async def test_access_and_preview_expiry(self):
        code = issue(self.inv, 'portal')
        with patch('pr0tect.response.utcnow', return_value=utcnow()+timedelta(minutes=3)):
            await self.post('login', code=code, status=403)
        token = (await self.post('login', code=issue(self.inv, 'portal')))['session']
        change = await self.post('preview', token, **proposal(self.c))
        key = change['ticket']
        session, _, *fields = self.c.tickets[key]
        self.c.tickets[key] = (session,0,*fields)
        await self.post('confirm', token, ticket=key, hostname=HOST, status=409)
        self.app.response.sessions[token] = 0
        await self.post('state', token, status=403)
        self.assertFalse(self.c.holds)

    async def test_restore_stop_with_no_alert_and_refuse_tampering(self):
        result = commit(self.c, proposal(self.c, minutes=0))
        self.assertIsNone(result['holds'][0]['expires'])
        self.assertEqual(await self.send(), 503)
        with self.assertRaises(Invalid):
            Traffic(self.gateway).start()
        self.c.close()
        self.c.start()
        self.assertTrue(self.c.counts()['stopped'])
        self.assertEqual(await self.send('POST','/publish'), 503)
        self.c.close()
        with self.inv._db:
            self.inv._db.execute("UPDATE events SET metadata='{}' WHERE kind='traffic_change'")
        with self.assertRaises(Invalid):
            self.c.start()


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux multi-process pool')
class SharedResponse(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = gateway_lab.GatewayAcceptance.asyncSetUp
    start = gateway_lab.GatewayAcceptance.start
    tls = gateway_lab.GatewayAcceptance.tls
    committed = gateway_lab.GatewayAcceptance.committed

    async def test_pooled_stop_reaches_existing_h2_and_new_connections(self):
        await self.start(session_requests=8)
        c = self.pool.gateway.traffic
        client = Client(*(await self.tls('h2')), 'h2')
        self.assertEqual((await client._h2(b'GET', b'/preview', b''))[0], 200)
        await self.committed(1)
        state = commit(c, proposal(c, minutes=0))
        self.assertEqual((await client._h2(b'GET', b'/preview', b''))[0], 503)
        async def send():
            result = await asyncio.to_thread(request, self.pool.port, self.ca, 'GET', '/preview')
            return result[0]
        self.assertEqual(await asyncio.gather(send(),send()), [503,503])
        self.assertEqual(self.origin_calls, 1)
        last = await self.committed(4)
        self.assertEqual(last['pause_id'], state['holds'][0]['id'])
        self.assertTrue(all(s.committed for s in self.pool.slots))
        commit(c, dict(version=state['version'], resume=state['holds'][0]['id']))
        self.assertEqual(await send(), 200)
        self.assertEqual(self.origin_calls, 2)

    async def test_shared_trigger_and_restart(self):
        await self.start()
        c = self.pool.gateway.traffic
        async def send():
            result = await asyncio.to_thread(request, self.pool.port, self.ca, 'POST', '/preview')
            return result[0]
        self.assertEqual(await send(), 200)
        event = await self.committed(1)
        commit(c, proposal(c, finding=event['finding'], choice='signature-WEB-001', armed=True))
        self.assertEqual([await send() for _ in range(3)], [200,200,503])
        await self.committed(4)
        self.assertEqual(self.origin_calls, 3)
        await self.pool.close()
        await self.start()
        self.assertEqual(await send(), 503)
        self.assertEqual(self.origin_calls, 3)
        self.assertEqual(self.pool.gateway.traffic.counts()['paused'], 1)
