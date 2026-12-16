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

    def test_bindings_and_suspension(self):
        for i,state in enumerate(('monitor','block','pending','retired')):
            self.rules[i]=dict(service='web',binding=binding(self.service),library='managed',state=state,cve='CVE-2024-1234')
        self.assertEqual(self.read()['patches'],dict(monitor=1,block=1,managed=2))
        self.assertEqual(self.read()['patch_cves'],1)
        self.intel.state['suspend']=True
        self.assertFalse(self.read()['patches'])
        self.intel.state['suspend']=False
        self.service.context['tenant']='B'
        self.assertEqual(self.read()['detached'],2)
        self.assertFalse(self.read()['patches'])

    def test_maintenance(self):
        self.app.customers.paused=lambda s:True
        d=self.read()
        self.assertEqual((d['running'],d['custom'],d['upload'],d['waf']),(False,0,'stopped',None))
