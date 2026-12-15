import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pr0tect.gateway_settings import Settings
from pr0tect.inventory import RULES, SETUP, inventory, parse
from pr0tect.rulesets import Rulesets, DEFAULT, Invalid, validate, verify
from pr0tect.waf import Firewall


class Inventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.root/RULES/'REQUEST-test.conf'
        self.file.parent.mkdir(parents=True)
        (self.root/SETUP).parent.mkdir(parents=True)
        (self.root/SETUP).write_text('SecAction "id:2,phase:1,pass"\n')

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
        self.assertFalse(preview['tests'][-1]['blocked'])
        self.assertTrue(preview['tests'][-1]['ids'])
        self.assertNotIn('portal',fw.pools)
        await change('approve',ticket=preview['ticket'])
        self.assertIn('portal',fw.pools)
        with self.assertRaises(Invalid):
            await change('approve',ticket=preview['ticket'])
        undo = await change('rollback')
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
