from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pr0tect.gateway_settings import Settings
from pr0tect.inventory import RULES, SETUP, inventory, parse
from pr0tect.rulesets import Rulesets, DEFAULT, Invalid, validate, verify, service_impact
from pr0tect.waf import Firewall


class Inventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.root/RULES/'REQUEST-test.conf'
        self.file.parent.mkdir(parents=True)
        (self.root/SETUP).parent.mkdir(parents=True)
        (self.root/SETUP).write_text('SecAction "id:2,phase:1,pass"\n')

    def test_service_impact(self):
        def pool(level, definition, removed=()):
            rows = [dict(id=str(n), level=str(n), tags=['test'], directive='SecRule',
                         definition=definition) for n in range(1, 4)]
            return SimpleNamespace(manifest=dict(rows=rows, settings=dict(level=level),
                                   accepted_ids=['1','2','2','3'], removed=removed))
        current = {'': pool(2, 'old')}
        staged = {'': pool(3, 'new', ['2']), 'private': pool(None, 'new')}
        shared, dedicated = service_impact(current, staged, [('a','a'), ('private','c'), ('b','b')])
        self.assertEqual(shared['services'], ['a','b'])
        self.assertEqual(shared['changes'], dict(added=['3'], removed=['2'], revised=['1']))
        self.assertIsNone(dedicated['after'])
        self.assertIsNone(dedicated['changes'])

    def test_chain(self):
        self.file.write_text("""# id:19
SecRule ARGS|!ARGS:a "@rx simple" \\
 "id:1,msg:'one, two',chain,severity:'warning',ref:'CVE-2024-12345'"
 SecRule ARGS "@rx two" "ctl:ruleRemoveById=3"
SecRuleRemoveById 123
""")
        rows,config = parse(self.file)
        self.assertEqual(config,['SecRuleRemoveById 123'])
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['label'],'one, two')
        self.assertEqual(rows[0]['chain'],1)
        self.assertEqual(rows[0]['exclusions'],['!ARGS:a','ruleRemoveById=3'])

    def test_comments_are_not_signatures(self):
        self.file.write_text('# CVE-2020-9999 disabled example\nSecRule x y "id:12,msg:sample"')
        m = inventory(self.root,[SETUP,RULES+'/'+self.file.name])
        self.assertEqual(m['comment_cves'],{'CVE-2020-9999':[[self.file.name,1]]})
        self.assertFalse(any(row['cves'] for row in m['rows']))

    def test_invalid(self):
        self.file.write_text('SecAction "id:2,pass"')
        failures = inventory(self.root,[SETUP,'missing'])['errors']
        self.assertIn('Duplicate ID 2',failures)
        self.assertIn('Missing missing',failures)
        for bad in ['SecRule x y "id:1,chain"','SecRule x y "pass"','SecAction \\']:
            self.file.write_text(bad)
            self.assertTrue(inventory(self.root,[SETUP])['errors'])

    def test_disagree(self):
        fw = Firewall()
        fw.verify(dict(ready=True,hashes={'a':'one'}))
        with self.assertRaisesRegex(OSError,'disagree'):
            fw.verify(dict(ready=True,hashes={'a':'two'}))
        self.assertFalse(fw.health()['ready'])

    def test_bad_digest(self):
        with patch('pr0tect.rulesets.download',return_value=b'bad'):
            with self.assertRaisesRegex(Invalid,'checksum'):
                verify(self.root,dict(version='1',name='sample',digest='bad'))


@unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires Ubuntu CRS')
class WorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_file(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        path = root/RULES/'REQUEST-invalid.conf'
        path.parent.mkdir(parents=True)
        (root/SETUP).parent.mkdir(parents=True)
        (root/SETUP).write_text('# empty')
        path.write_text('SecAction "id:2,nosuchaction"')
        fw = Firewall(root,expected=[SETUP,str(path.relative_to(root))])
        self.addAsyncCleanup(fw.close)
        with self.assertRaisesRegex(OSError,'REQUEST-invalid'):
            await fw.start()
        self.assertFalse(fw.available)

    async def test_stable_discovery_preserves_manual_lts_and_pending_approval(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        fw=Rulesets(root)
        self.addAsyncCleanup(fw.close)
        await fw.start()
        routes=SimpleNamespace(items={})
        old=fw.manifest
        lts=dict(channel='4.x LTS',version='4.25.2')
        stable=dict(channel='latest',version='99.10.1')
        fw.pending=dict(ticket='retained')
        with patch('pr0tect.rulesets.latest',side_effect=[lts,stable]) as fetch:
            await fw.request('lts',{},'operator',routes)
            status=await fw.request('discover',{},'scheduler',routes)
            self.assertEqual([c.args for c in fetch.call_args_list],[(True,),()])
        self.assertEqual(status['latest'],lts)
        self.assertTrue(status['newer'])
        self.assertEqual(Rulesets(root).status()['stable'],stable)
        self.assertIs(fw.manifest,old)
        self.assertEqual(fw.pending['ticket'],'retained')
        with patch('pr0tect.rulesets.latest',return_value=dict(version=old['package'].split('-')[0])),patch('pr0tect.rulesets.verify') as verify_release:
            self.assertTrue((await fw.request('preview',{},'operator',routes))['current'])
            verify_release.assert_not_called()
        self.assertFalse(fw.status()['newer'])
        self.assertIsNone(fw.status()['updated'])

    async def test_policy_and_rollback(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        fw = Rulesets(root)
        self.addAsyncCleanup(fw.close)
        await fw.start()
        self.assertTrue(fw.available)
        self.assertEqual(fw.pools[''].active,2)
        manifest = fw.manifest
        self.assertEqual(len(manifest['rows']),len(set(manifest['ids'])))
        self.assertTrue(all(not x.startswith('RESPONSE') for x in manifest['loaded']))
        for changes in [dict(level=0),dict(rule='949110',route='/'),dict(rule='*',route='/')]:
            with self.assertRaises(Invalid):
                validate(dict(DEFAULT,**changes),manifest)
        routes = SimpleNamespace(settings=Settings(root),items={'portal':SimpleNamespace(c=dict(kind='https',host='app.example'))})
        async def change(op,**data):
            return await fw.request(op,data,'operator',routes)
        sample = dict(DEFAULT,mode='monitor',level=2)
        preview = await change('policy',service='portal',policy=sample)
        impact = preview['impact'][0]
        self.assertGreater(impact['after'], impact['before'])
        routes.items['portal'].instance = 'replacement'
        with self.assertRaises(Invalid):
            await change('approve', ticket=preview['ticket'])
        self.assertNotIn('portal', fw.pools)
        preview = await change('policy', service='portal', policy=sample)
        self.assertFalse(preview['tests'][-1]['blocked'])
        self.assertTrue(preview['tests'][-1]['ids'])
        self.assertNotIn('portal',fw.pools)
        await change('approve',ticket=preview['ticket'])
        self.assertIn('portal',fw.pools)
        with self.assertRaises(Invalid):
            await change('approve',ticket=preview['ticket'])
        undo = await change('rollback')
        self.assertEqual(undo['impact'][0]['after'], impact['before'])
        await change('approve',ticket=undo['ticket'])
        self.assertNotIn('portal',fw.pools)
        self.assertEqual(Rulesets(root).status()['policies'],{})


class TimeWindows(unittest.IsolatedAsyncioTestCase):
    async def test_private_totals_and_expiry(self):
        from pr0tect.activity import Activity
        root = Path(self.enterContext(TemporaryDirectory()))
        with patch('pr0tect.activity.time.time',return_value=3600):
            a = Activity(root)
            a.record({'name':'one','kind':'https'},'id','192.0.2.1','blocked','WAF',403,dict(ids=['12']))
            a.record({'name':'two','kind':'tcp'},'id','192.0.2.2','blocked','Network policy')
            await a.flush()
            b = Activity(root)
            self.assertFalse(b.events)
            self.assertNotIn('192.0.2.',b.series_path.read_text())
            self.assertEqual(b.series()['hours'][1],dict(blocked=1,inspected=1,waf=1))
        with patch('pr0tect.activity.time.time',return_value=7200):
            self.assertFalse(b.series()['minutes'])
            self.assertTrue(b.series()['hours'])
        with patch('pr0tect.activity.time.time',return_value=721*3600):
            self.assertFalse(b.series()['hours'])


@unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires Ubuntu CRS')
class ScopedRule(unittest.IsolatedAsyncioTestCase):
    async def test_argument_exception_never_suppresses_other_routes_or_rules(self):
        import h11
        from pr0tect.transport import Message
        policy = dict(DEFAULT,rule='941100',route='/notes',arg='text')
        pool = Firewall(policy=policy)
        self.addAsyncCleanup(pool.close)
        await pool.start()
        for route,arg,excluded in [('/notes','text',True),('/notes','other',False),('/other','text',False)]:
            target = route+'?'+arg+'=%3Cscript%3Ealert(1)%3C/script%3E'
            req = Message(h11.Request(method='GET',target=target,headers=[
                ('Host','app.example'),('User-Agent','client'),('Accept','*/*')]),b'')
            result = await pool.inspect(req,'127.0.0.1','127.0.0.1',443)
            self.assertEqual('941100' not in result['ids'],excluded)
            self.assertTrue(result['blocked'])
            self.assertIn('941110',result['ids'])


class Reviews(unittest.TestCase):
    def test_review_metadata_only_and_conflict(self):
        from pr0tect.activity import Activity
        from pr0tect.gateway_metrics import Operations
        root = Path(self.enterContext(TemporaryDirectory()))
        activity = Activity(root)
        app = SimpleNamespace(listeners=SimpleNamespace(activity=activity))
        ops = Operations(app)
        ops.load(root)
        activity.record(dict(kind='https',name='portal'),'instance','192.0.2.2','blocked','WAF',403,
                        dict(ids=['941100'],route='private-fingerprint',crs='test'))
        data = dict(id=activity.events[0]['event_id'],decision='False positive',previous=None)
        ops.review(data,'tester')
        self.assertEqual(ops.path.stat().st_mode & 0o777,0o600)
        self.assertNotIn('192.0.2.2',ops.path.read_text())
        self.assertNotIn('private-fingerprint',ops.path.read_text())
        other = Operations(app)
        other.load(root)
        self.assertEqual(other.reviews[0]['ids'],['941100'])
        with self.assertRaises(Invalid):
            other.review(data,'other')
        with self.assertRaises(Invalid):
            other.review(dict(data,id='unknown'),'other')
        activity.events.clear()
        other.review(dict(data,previous='False positive',decision='Reopened'),'other')
        self.assertEqual(other.reviews[0]['decision'],'Reopened')

    def test_aggregate_dimensions(self):
        from pr0tect.activity import Activity
        a = Activity(Path(self.enterContext(TemporaryDirectory())))
        for reason,result,fields in [('Country restriction','blocked',{}),('Network policy','blocked',{}),
                                    ('Gateway error','errors',dict(origin_failure='TLS')),
                                    ('WAF','blocked',dict(response='response',ids=['950130']))]:
            a.record(dict(name='test',kind='https'),'instance','192.0.2.1',result,reason,403,fields)
        self.assertEqual(sum(a.web_hours.values(),Counter()),
                         dict(blocked=3,country=1,network=1,errors=1,origin_failed=1,origin_tls=1,
                              waf=1,inspected=1,outbound=1,withheld=1))

    def test_damaged_review_history_does_not_get_overwritten(self):
        from pr0tect.gateway_metrics import Operations
        root = Path(self.enterContext(TemporaryDirectory()))
        path = root/'finding-reviews.json'
        path.write_text('{')
        ops = Operations(None)
        ops.load(root)
        self.assertTrue(ops.review_error)
        with self.assertRaises(Invalid):
            ops.review({},'operator')
        self.assertEqual(path.read_text(),'{')


@unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires Ubuntu CRS')
class ResponseLease(unittest.IsolatedAsyncioTestCase):
    async def test_cancellation_does_not_reuse_pending_transaction(self):
        import asyncio
        import h11
        from pr0tect.transport import Message
        fw = Firewall(policy=dict(DEFAULT,outbound=4))
        self.addAsyncCleanup(fw.close)
        await fw.start()
        entered = asyncio.Event()
        req = Message(h11.Request(method='GET',target='/',headers=[
            ('Host','app.example'),('User-Agent','client'),('Accept','*/*')]),b'')
        async def slow(ids):
            entered.set()
            await asyncio.Future()
        args = (req,'127.0.0.1','127.0.0.1',443)
        task = asyncio.create_task(fw.inspect(*args,origin=slow))
        await asyncio.wait_for(entered.wait(),4)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(fw.active,1)
        async def fresh(ids):
            return Message(h11.Response(status_code=200,headers=[]),b'ordinary')
        result = await fw.inspect(*args,origin=fresh)
        self.assertFalse(result['blocked'])
        self.assertEqual(result['response'],'response')
        self.assertEqual(fw.active,2)
