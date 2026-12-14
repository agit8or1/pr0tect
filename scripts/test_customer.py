"""Tenant-scoped report and policy template acceptance, including the loopback dashboard."""
import asyncio
from datetime import timedelta
import http.client
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account, save
from pilot_support import Canary
import test_dashboard
import test_traffic
from pr0tect import client_report, templates
from pr0tect.__main__ import arguments, execute
from pr0tect.advisories import ingest
from pr0tect.coverage import fingerprint
from pr0tect.lab import HOST, ROOT, profile
from pr0tect.profile import Invalid, MAX_BYTES
from pr0tect.store import stamp, utcnow

VENDOR = (ROOT/'examples/atlas-osv.json').read_bytes()
BASE = json.loads((ROOT/'examples/portal-policy.json').read_bytes())


def encode(data):
    return json.dumps(data).encode()


def target(name, **options):
    return dict(service=name, profile_revision=1, policy_revision=1, **options)


def plan(*waves):
    return dict(version=1, name='customer-policy', tenant='atlas',
                template={'/publish':dict(methods=['POST','PUT'], max_bytes=65536, content_types=[])},
                overrides={'/publish':dict(max_bytes=4096)}, waves=list(waves))


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        session = Account(self.home/'atlas').open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        self.doc = json.loads(profile(HOST,8443))
        self.doc['listeners'][1].update(via='direct', check='secret-listener-note')
        self.doc['owner'] = 'secret-owner'
        save(self.inv, encode(self.doc), reason='secret-reason')
        policy = dict(BASE, custom_rules=[dict(kind='request', route='/preview', method='GET')])
        self.inv.save_policy(encode(policy),0,'secret-policy-note')

    def test_two_customers_same_service_and_redacted_exports(self):
        ingest(self.inv,'vendor','osv','secret-terms',VENDOR)
        with Account(self.home/'other','other').open() as other:
            save(other, encode(dict(self.doc,tenant='other',listeners=[],observations=[])))
            another = client_report.snapshot(other)
            self.assertEqual(another['tenant'],'other')
            self.assertEqual(another['totals']['updates'],0)
            self.assertEqual(another['totals']['exposed'],0)
            self.assertIn('build', another['services'][0]['actions'])
            self.assertEqual(another['vendor_status'],'unavailable')
            with self.assertRaises(Invalid):
                templates.preview(other, encode(plan([target('portal')])))
        before = self.inv._db.total_changes
        for fmt in ('html','json'):
            destination = self.home/('summary.'+fmt)
            cmd = arguments(['client-report',str(destination),'--format',fmt])
            with patch('socket.create_connection', side_effect=AssertionError):
                result = execute(cmd,self.inv)
            self.assertEqual(result['totals']['updates'],1)
            self.assertEqual(result['totals']['direct'],1)
            self.assertEqual(result['totals']['exposed'],1)
            if os.name == 'posix':
                self.assertEqual(destination.stat().st_mode & 0o777,0o600)
            content = destination.read_text(encoding='utf-8')
            self.assertIn('CVE-2099-0001',content)
            for private in ('secret-',HOST,'operator','other','8443','web-01','demo-1','/preview','example.org'):
                self.assertNotIn(private,content)
            if fmt == 'html':
                self.assertIn("default-src 'none'",content)
                self.assertNotIn('<script',content)
            else:
                self.assertEqual(json.loads(content)['services'][0]['monitor_rules'],1)
            with self.assertRaises(FileExistsError):
                execute(cmd, self.inv)
            self.assertEqual(destination.read_text(encoding='utf-8'),content)
        self.assertEqual(before, self.inv._db.total_changes)

    def test_stale_feeds_incomplete_builds_and_failed_refresh(self):
        ingest(self.inv,'vendor','osv','Synthetic',VENDOR)
        with patch('pr0tect.client_report.utcnow',return_value=utcnow()+timedelta(days=8)):
            snapshot = client_report.snapshot(self.inv)
        self.assertEqual(snapshot['vendor_status'],'needs review')
        self.assertEqual(snapshot['totals']['updates'],0)
        self.assertEqual(snapshot['services'][0]['unresolved'],['CVE-2099-0001'])
        with self.assertRaises(Invalid):
            ingest(self.inv,'vendor','osv','Synthetic',b'not a snapshot')
        summary = client_report.snapshot(self.inv)
        self.assertEqual(summary['vendor_status'],'needs review')
        self.assertEqual(summary['totals']['updates'],1)

    def test_unrelated_advisories_and_duplicate_sources(self):
        ingest(self.inv,'one','osv','Synthetic',VENDOR)
        ingest(self.inv,'two','osv','Synthetic',VENDOR)
        extra = json.loads(VENDOR)
        extra.update(id='OTHER-1',aliases=[])
        extra['affected'][0]['package']['name']='other/package'
        ingest(self.inv,'extra','osv','Synthetic',encode(extra))
        result = client_report.snapshot(self.inv)
        self.assertEqual(result['services'][0]['updates'],['CVE-2099-0001'])
        self.assertNotIn('OTHER-1',json.dumps(result))

    def test_certificate_count_uses_latest_without_identity_fields(self):
        now = utcnow()
        with self.inv._write():
            for name, days in [('tls',-1),('tls',60),('leaf',7)]:
                self.inv._event('portal','certificate_asset',dict(label=name,issuer='private issuer',
                    valid_from=stamp(now-timedelta(days=5)),expires=stamp(now+timedelta(days=days))))
        result = client_report.snapshot(self.inv)
        self.assertEqual(result['totals']['certificates_due'],1)
        self.assertEqual(result['services'][0]['certificates'],2)
        self.assertNotIn('private issuer',json.dumps(result))

    def test_reports_and_plans_refuse_viewers(self):
        with self.inv._db:
            self.inv._db.execute("UPDATE operators SET role='viewer',seed=NULL")
        with self.assertRaises(Invalid):
            client_report.export(self.inv,self.home/'viewer.html','html')
        self.assertFalse((self.home/'viewer.html').exists())
        with self.assertRaises(Invalid):
            templates.preview(self.inv,encode(plan([target('portal')])))
        with self.assertRaises(Invalid):
            execute(arguments(['template-preview',str(self.home/'missing')]),self.inv)

    def test_inheritance_across_waves_preserves_other_policy_settings(self):
        save(self.inv,encode(dict(self.doc,service='orders')))
        self.inv.save_policy(encode(dict(BASE,service='orders')),0,'Review')
        order = target('orders',overrides={'/publish':dict(max_bytes=8192,methods=['POST'])})
        change = plan([target('portal')],[order])
        path = self.home/'plan.json'
        path.write_bytes(encode(change))
        before = self.inv._db.total_changes
        result = execute(arguments(['template-preview',str(path)]),self.inv)
        self.assertEqual(result,templates.preview(self.inv,encode(change)))
        self.assertEqual(self.inv._db.total_changes,before)
        self.assertFalse(result['applied'])
        self.assertEqual(result['waves'],2)
        first, second = result['services']
        self.assertEqual([f['source'] for f in first['settings']],['template','customer','template'])
        self.assertEqual([f['source'] for f in second['settings']],['service','service','template'])
        self.assertEqual([f['changed'] for f in second['settings']],[False,False,True])
        self.assertEqual(first['settings'][1]['proposed'],4096)
        doc = self.inv.show('portal',policy=True)['policy']
        self.assertEqual(doc['routes'][0]['max_bytes'],8192)
        doc['routes'][0].update(methods=['POST','PUT'],max_bytes=4096,content_types=[])
        self.assertEqual(first['proposed_digest'],fingerprint(doc))
        self.assertNotIn('custom_rules',json.dumps(result))

    def test_invalid_plans_fail_without_partial_application(self):
        item = target('portal')
        change = plan([item])
        before = self.inv._db.total_changes
        for bad in (dict(change,version=True),dict(change,tenant='other'),plan([item],[item]),
                    plan([dict(item,policy_revision=True)]),plan([item],[]),plan([item],[target('missing')]),
                    plan([item]*65),plan(*([[item]]*17)),dict(change,extra='apply'),
                    dict(change,overrides={'/preview':dict(max_bytes=3)}),
                    dict(change,template={'/publish':dict(max_bytes=-1)}),
                    dict(change,template={'/publish':dict(action='apply')}),
                    dict(change,template={'/other':dict(methods=['GET'])},overrides={})):
            with self.assertRaises(Invalid):
                templates.preview(self.inv,encode(bad))
        for bad in (b' '* (MAX_BYTES+1), b'{"tenant":"atlas","tenant":"other"}', b'\xff'):
            with self.assertRaises(Invalid):
                templates.preview(self.inv,bad)
        self.assertEqual(self.inv._db.total_changes,before)
        self.inv.save_policy(encode(BASE),1,'Revised')
        with self.assertRaises(Invalid):
            templates.preview(self.inv,encode(change))
        save(self.inv,encode(self.doc),1)
        with self.assertRaises(Invalid):
            templates.preview(self.inv,encode(plan([dict(item, policy_revision=2)])))


class Dashboard(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_dashboard.DashboardTests.asyncSetUp

    async def post(self,route,body=None,expected=200,**headers):
        def submit():
            client = http.client.HTTPConnection('127.0.0.1',self.app.port,timeout=6)
            try:
                client.request('POST','/api/'+route,body,
                               {'Content-Type':'application/json',**self.auth,**headers})
                with client.getresponse() as response:
                    self.assertEqual(response.status,expected)
                    raw = response.read()
                    self.assertNotIn(self.app.token.encode(),raw)
                    return json.loads(raw) if expected==200 else {}
            finally:
                client.close()
        return await asyncio.to_thread(submit)

    async def test_session_origin_and_review_only(self):
        for name,body in [('client-report',None),('template-preview',encode(plan([target('portal')])))]:
            await self.post(name,body,403,Origin='https://wrong.example')
            await self.post(name,body,403,**{'X-Pr0tect-Session':'other'})
        preview = await self.post('template-preview',body)
        self.assertEqual(preview['services'][0]['changed'],3)
        self.assertEqual(self.app.gateway.monitor.revision,1)
        await self.post('template-preview',body,400,**{'Content-Type':'text/plain'})
        await self.post('client-report',b'{}',400)
        report = await self.post('client-report')
        self.assertIn('Fictional lab',report['html'])
        self.assertTrue(report['report']['lab'])
        self.assertNotIn(HOST,report['html'])

    async def test_pause_expiry_redaction_and_tampering(self):
        await self.app.run(['method'])
        controller = self.app.gateway.traffic
        key = controller.state()['alerts'][0]['id']
        test_traffic.commit(controller,test_traffic.proposal(controller,finding=key,choice='source'))
        inv = self.app.gateway.inventory
        report = await self.post('client-report')
        self.assertEqual(report['report']['totals']['controls'],1)
        self.assertIn('Source pause',report['html'])
        hold = next(iter(controller.holds.values()))
        for secret in (key,hold['target'],hold['owner'],hold['id']):
            self.assertNotIn(secret,json.dumps(report))
        with patch('pr0tect.client_report.utcnow',return_value=utcnow()+timedelta(minutes=6)):
            self.assertEqual(client_report.snapshot(inv)['totals']['controls'],0)
        self.assertEqual(len(controller.holds),1)
        with inv._db:
            inv._db.execute("UPDATE events SET metadata='{}' WHERE kind='traffic_change'")
        await self.post('client-report',expected=400)


class Trial(Canary, unittest.IsolatedAsyncioTestCase):
    async def test_report_honors_trial_and_exception_expiry_without_mutation(self):
        asyncio.get_running_loop().slow_callback_duration=5
        await self.start_lab()
        await self.activate()
        self.stage.exception(self.token['data']['digest'],'private-owner',self.deadline(300))
        self.stage.preapprove(self.stage.restriction('127.0.0.1',self.deadline(120)))
        before=self.inv._db.total_changes
        report=client_report.snapshot(self.inv)
        self.assertEqual(report['totals']['controls'],3)
        self.assertNotIn('private-owner',json.dumps(report))
        self.assertNotIn('127.0.0.1',json.dumps(report))
        with patch('pr0tect.client_report.utcnow',return_value=self.clock+timedelta(minutes=8)):
            self.assertEqual(client_report.snapshot(self.inv)['totals']['controls'],1)
        self.assertEqual(self.inv._db.total_changes,before)
        with self.inv._db:
            self.inv._db.execute("UPDATE stages SET payload='{}'")
        with self.assertRaises(Invalid):
            client_report.snapshot(self.inv)
