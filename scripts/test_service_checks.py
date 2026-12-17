"""Service dashboard accounting uses the same identity as gateway enforcement."""
from types import SimpleNamespace as NS
import unittest

from pr0tect.gateway_metrics import Operations
from pr0tect.intelligence import binding


class Checks(unittest.TestCase):
    def setUp(self):
        self.service=NS(server=NS(is_serving=lambda:True),route={},context={'tenant':'A'},
            c=dict(name='web',kind='https',host='app.test',port=443,address='127.0.0.1',upstream=8443,identity='origin'))
        self.rules={}
        self.av=dict(ready=True,services={'web':dict(attached=True,mode='monitor')})
        self.intel=NS(state=dict(rules=self.rules,suspend=False),services=lambda:{'web':self.service},
                      uploads=NS(status=lambda:self.av))
        entries=[dict(id=str(i),level=str(i),tags=['sql','xss'],directive='SecRule') for i in range(1,5)]
        entries.append(dict(id='5',directive='SecAction'))
        manifest=dict(accepted_ids=['1','2','3','5','5'],rows=entries,removed=['2'],package='test',
                      settings=dict(mode='monitor',level=2,response=False))
        self.pool=NS(manifest=manifest,health=lambda:dict(ready=True))
        self.app=NS(intelligence=self.intel,firewall=NS(pools={'':self.pool}),
            customers=NS(paused=lambda s:False),settings=NS(config=dict(rules=[
                dict(service='web',enabled=True),dict(service='web',enabled=False),dict(service='other',enabled=True)])))

    def read(self):
        return Operations(self.app).service_checks()['web']

    def test_unique_conditions_and_removals(self):
        d=self.read()
        w=d['waf']
        self.assertEqual((w['ids'],w['conditions'],w['tagged'],w['removed'],w['within']),(4,3,3,1,1))
        self.assertEqual((d['custom'],d['upload']),(1,'monitor'))
        self.pool.health=lambda:dict(ready=False)
        self.assertIsNone(self.read()['waf'])
        self.av['ready']=False
        self.assertEqual(self.read()['upload'],'unavailable')

    def test_distinct_feed_membership(self):
        import tempfile
        from pathlib import Path
        from pr0tect import intel_feeds as feeds
        with tempfile.TemporaryDirectory() as tmp:
            self.intel.folder = folder = Path(tmp)
            feeds.init(folder)
            self.intel.sources = {}
            ops = Operations(self.app)
            a, b, c = ('CVE-2024-1001', 'CVE-2024-1002', 'CVE-2024-1003')
            self.assertIsNone(ops.feed_matches({a}))
            def store(ids):
                feeds.store(folder, 'cve', [(i, 'Test', '2026-01-01', None, {}) for i in ids], str(len(ids)))
            store([a, b])
            self.intel.sources = feeds.inspect_db(folder)
            self.pool.manifest['rows'][0]['cves'] = [a, b]
            row = self.read()
            other = dict(row, patch_ids=[a, c], patch_blocks=[a, c])
            checks = {'web': row, 'second': other}
            result = ops.traffic_cves(checks)
            self.assertEqual(result, dict(named=[a, b, c], linked=[a, b], missing=0,
                                          count=2, blocking=1, monitoring=1))
            self.assertEqual(ops.traffic_cves({})['count'], 0)
            available = ops.traffic_cves({}, {a, b, c})
            self.assertEqual(available['catalog'], dict(codes=[a, b, c], in_feed=[a, b]))
            self.assertEqual((available['count'], available['blocking']), (0, 0))
            active = ops.traffic_cves(checks, {b, c})
            self.assertEqual(active['catalog']['in_feed'], [b])
            self.assertEqual(active['linked'], [a, b])
            self.assertIsNone(ops.traffic_cves({'web': dict(row, waf=None)})['count'])
            store([a, b, c])
            self.assertIsNone(ops.feed_matches({c}))
            self.intel.sources = feeds.inspect_db(folder)
            self.assertEqual(ops.traffic_cves(checks)['blocking'], 2)

    def test_route_cve_references(self):
        manifest = self.pool.manifest
        for row in manifest['rows']:
            row['cves'] = ['CVE-2024-100' + row['id']]
        self.assertEqual(self.read()['waf']['references'], {'CVE-2024-1001': ['1']})
        manifest['settings']['level'] = 4
        self.assertEqual(self.read()['waf']['references'], {'CVE-2024-1001': ['1'], 'CVE-2024-1003': ['3']})
        manifest['settings']['level'] = None
        self.assertEqual(self.read()['waf']['references'], {})
        self.service.server = None
        self.assertIsNone(self.read()['waf'])

    def test_bindings_and_suspension(self):
        for i,state in enumerate(('monitor','block','pending','retired')):
            self.rules[i]=dict(service='web',binding=binding(self.service),library='managed',state=state,rule=dict(cve='CVE-2024-1234'))
        self.assertEqual(self.read()['patches'],dict(monitor=1,block=1,managed=2))
        self.assertEqual(self.read()['patch_cves'],1)
        self.assertEqual(self.read()['patch_ids'],['CVE-2024-1234'])
        self.intel.state['suspend']=True
        self.assertFalse(self.read()['patches'])
        self.intel.state['suspend']=False
        self.service.context['tenant']='B'
        self.assertEqual(self.read()['detached'],2)
        self.assertFalse(self.read()['patches'])

    def test_detection_and_evaluation_attribution(self):
        rule = dict(directive='SecRule', categories=['generic'], tags=['generic'], severity='HIGH', cves=[])
        rows = {'1': rule, '2': dict(rule, source='REQUEST-949-BLOCKING-EVALUATION.conf'),
                '3': dict(rule, directive='SecAction'), '4': dict(rule, tags=[])}
        event = dict(crs='current', ids=['1','1','2','3','4','5'])
        findings = Operations.request_findings(event, rows, 'current')
        self.assertEqual([(f['id'], f['evaluation']) for f in findings], [('1', False), ('2', True)])
        self.assertEqual(Operations.request_findings(event, rows, 'different'), [])
        self.assertEqual(Operations.request_findings({}, rows, None), [])
        self.assertEqual(Operations.request_findings(dict(crs='current'), rows, 'current'), [])

    def test_maintenance(self):
        self.app.customers.paused=lambda s:True
        d=self.read()
        self.assertEqual((d['running'],d['custom'],d['upload'],d['waf']),(False,0,'stopped',None))

    def test_catalog_scope_and_retired_instances(self):
        from collections import deque
        import time
        self.service.instance='now'
        other=NS(server=self.service.server,c=dict(self.service.c,name='second'),instance='another')
        items={'web':self.service,'second':other}
        def event(instance,age=0,package='test'):
            return dict(kind='https',time=int(time.time())-age,crs=package,instance=instance,ids=['1','1'])
        events=deque([event('another'),event('now',1),event('now',3),event('retired',5),event('now',6,'old')])
        self.app.listeners=NS(items=items,activity=NS(events=events))
        fw=self.app.firewall
        fw.manifest=manifest=self.pool.manifest
        manifest.update(files=[],loaded=[])
        for row in manifest['rows']:
            row.update(cves=[])
        fw.pools['second']=NS(manifest=dict(manifest,removed=['1']),health=self.pool.health)
        fw.state=dict(current=dict(policies={'web':dict(rule='1')}))
        fw.status=lambda:{}
        ops=Operations(self.app)
        def read():
            return ops.catalog(dict(signatures=[dict(id='1')]))
        data=read()
        row=data['signatures'][0]
        self.assertEqual(row['matches'],4)
        self.assertEqual(row['by_service']['web'],dict(matches=2,last=events[1]['time']))
        self.assertEqual(row['by_service']['second']['matches'],1)
        self.assertEqual(data['coverage']['removals'],dict(web=['2'],second=['1']))
        self.assertEqual(data['coverage']['tagged'],3)
        self.assertEqual(data['coverage']['policy'],dict(within=2,blocking=0,monitor_only=2))
        second = fw.pools['second'].manifest
        second['settings'] = dict(manifest['settings'],mode='block',level=3)
        second['removed'] = ['2']
        self.assertEqual(read()['coverage']['policy'],dict(within=2,blocking=2,monitor_only=0))
        second['settings']['level'] = None
        self.assertIsNone(read()['coverage']['policy'])
        self.app.customers.paused=lambda s:s is other
        self.assertEqual(read()['signatures'][0]['services'],['web'])
        self.service.server=NS(is_serving=lambda:False)
        self.assertEqual(read()['coverage']['services'],[])
        self.assertEqual(read()['coverage']['policy']['within'],0)
        manifest['rows'][0]['cves'] = ['CVE-2024-1001']
        manifest['rows'][1]['cves'] = ['CVE-2024-1002']
        preview = read()['coverage']
        self.assertEqual(preview['eligible_count'], 1)
        self.assertEqual(preview['references'], {'CVE-2024-1001': ['1']})
        manifest["settings"]["level"] = None
        preview = read()["coverage"]
        self.assertIsNone(preview["eligible_count"])
        self.assertEqual(preview["policy"]["within"], 0)
        self.assertEqual(read()['signatures'][0]['services'],[])

    def test_signature_totals(self):
        coverage = dict(policy=dict(within=13, blocking=8, monitor_only=5))
        row = dict(running=True, waf={}, custom=1, patches=dict(block=1, monitor=2), upload='monitor')
        checks = dict(one=row, two=dict(row), paused=dict(row, running=False, upload='block'))
        def totals(count=1000):
            scan = Operations.scan_inventory(checks, coverage)
            return Operations.signature_totals(checks, scan, coverage, count)
        self.assertEqual(totals(), dict(total=1021, blocking=12, monitoring=1009,
                                        http=21, malware=1000, scanner_missing=False))
        checks['two']['upload']='block'
        self.assertEqual((totals()['blocking'], totals()['monitoring']), (1012, 9))
        for item in checks.values():
            item['upload']='off'
        self.assertEqual(totals()['total'], 21)
        checks['two']['upload']='unavailable'
        self.assertIsNone(totals(None)['total'])
        checks['two']['upload']='off'
        checks['two']['waf']=None
        self.assertIsNone(totals()['total'])
        self.assertEqual(Operations.signature_totals({}, Operations.scan_inventory({}, None), None, 1000)['total'], 0)

    def test_scan_inventory(self):
        coverage=dict(policy=dict(within=13))
        row=dict(running=True,waf={},custom=2,patches=dict(block=1,monitor=2,managed=3))
        checks=dict(one=row,two=row,paused=dict(row,running=False))
        self.assertEqual(Operations.scan_inventory(checks,coverage),
                         dict(waf=13,custom=4,patches=6,total=23,missing=0))
        self.assertEqual(Operations.scan_inventory({},None)['total'],0)
        self.assertIsNone(Operations.scan_inventory(checks,None)['total'])
        checks['two']=dict(row,waf=None)
        self.assertIsNone(Operations.scan_inventory(checks,coverage)['total'])
