"""Isolated tests for the Build 15 lab features."""
import contextlib
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import console
import feed
import router
import sensor
import test_router


class ProductionChecks(unittest.TestCase):
    def setUp(self):
        fixture=test_router.RouterChecks()
        fixture.setUp()
        self.c,self.nic=fixture.c,fixture.nic

    def test_otp_vector_and_replay(self):
        seed=b'12345678901234567890'
        self.assertEqual(console.otp(seed,1),'287082')
        with tempfile.TemporaryDirectory() as tmp, patch.object(console,'DB',Path(tmp)/'admin.bin'), \
                patch.object(console.time,'time',return_value=59),patch.object(console.os,'sync'), \
                patch.object(console,'password',return_value='287082'):
            console.DB.with_suffix('.otp').write_bytes(seed+bytes(8))
            self.assertTrue(console.factor(contextlib.nullcontext))
            self.assertFalse(console.factor(contextlib.nullcontext))

    def test_isp(self):
        self.nic['eth3']=self.c['macs']['eth3']='02:00:00:00:00:03'
        self.c.update(backups=[dict(nic='eth3',address='10.44.0.15/24',gateway='10.44.0.2')],
                      advanced=dict(probes={'eth1':'1.1.1.1','eth3':'8.8.8.8'}))
        router.validate(self.c,self.nic)
        p=router.policy(self.c,None)
        self.assertIn('ct mark set 801',p)
        self.assertIn('meta mark set ct mark',p)
        self.assertIn('oifname "eth3" ip daddr 8.8.8.8 icmp type echo-request',p)
        for bad in ['127.0.0.1','10.44.0.2','1.1.1.1; echo','224.0.0.1']:
            self.c['advanced']['probes']['eth3']=bad
            with self.assertRaises(ValueError):
                router.validate(self.c,self.nic)

    def test_replay_requires_mapping_observation_approval_and_votes(self):
        features=dict(severity=8,exploited=False,exposed=True)
        x=dict(assets=[dict(host='172.20.10.2',product='web')],approved=['x'],
               training=[dict(features,recommend=True)]*3,catalog=[dict(features,product='web',port=80,id='x')])
        self.c['advanced']=dict(inspect=x)
        router.validate(self.c,self.nic)
        event=['date','192.168.44.1','172.20.10.2','80','pr0tect service access x']
        other=event.copy()
        other[3]='81'
        rows=sensor.candidates(self.c,[event,other])
        self.assertEqual([v['replayHits'] for v in rows],[1])
        self.assertIn('timeout 120s',router.policy(self.c,None))
        for key in ('training','approved','assets'):
            original=x[key]
            x[key]=[]
            self.assertFalse(sensor.candidates(self.c,[event]))
            x[key]=original
        self.c['forwards']=[]
        self.assertFalse(sensor.candidates(self.c,[event]))

    def test_nvd_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            db=root/'cve.db'
            def write(year,digest=None):
                data=json.dumps(dict(version='2.0',totalResults=1,startIndex=0,
                    vulnerabilities=[dict(cve=dict(id='CVE-'+str(year)+'-1234',vulnStatus='Analyzed'))])).encode()
                packed=gzip.compress(data)
                (root/f'{year}.json.gz').write_bytes(packed)
                sha=digest or hashlib.sha256(data).hexdigest()
                (root/f'{year}.meta').write_text(f'sha256:{sha}\nsize:{len(data)}\ngzSize:{len(packed)}\nlastModifiedDate:2026-01-01T00:00:00Z')
            write(2023)
            write(2024,'0'*64)
            with self.assertRaises(ValueError):
                feed.sync(db,[2023,2024],root)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute('select count(*) from cve').fetchone()[0],0)
            write(2024)
            for _ in range(2):
                self.assertEqual(feed.sync(db,[2023,2024],root),2)
            template=dict(id='CVE-2023-1234',product='web',version='1.2',port=80,severity=8,exposed=True,exploited=False)
            host=dict(host='172.20.10.2',observed=time.time(),software=[dict(product='web',version='1.2')])
            with sqlite3.connect(db) as conn:
                self.assertTrue(feed.project(conn,[host],[template])['assets'])
                for change in [dict(version='1.3'),dict(product='linksys')]:
                    self.assertFalse(feed.project(conn,[host],[dict(template,**change)])['catalog'])
                host['observed']-=86401
                self.assertFalse(feed.project(conn,[host],[template])['assets'])

    @patch('subprocess.check_output',return_value='installed\tweb\t1.2\nconfig-files\told\t0.1\n')
    def test_collect(self,run):
        self.assertEqual(feed.collect('172.20.10.2')['software'],[dict(product='web',version='1.2')])
