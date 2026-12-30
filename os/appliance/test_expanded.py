"""Regression gates for expanded offline media and safe data handling."""
import ipaddress
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import zlib
from contextlib import nullcontext
from unittest.mock import Mock
import incidents, operators, router, sensor, storage, threat

class ExpandedTests(unittest.TestCase):
    def test_persist_bounded_history_and_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'alerts.json'
            a=incidents.Incidents(path)
            for i in range(70): a.event(str(i),'warning')
            a.acknowledge(70,'admin')
            b=incidents.Incidents(path)
            self.assertEqual(len(b.history),64)
            self.assertEqual(b.serial,71)
            self.assertEqual(b.history[1]['ack'],'admin')
            self.assertEqual(b.event('new')['id'],72)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            path.write_text('broken');self.assertEqual(incidents.Incidents(path).history,[])
            path.unlink();path.mkdir()
            a.event('Disk failure');self.assertTrue(a.persistence_error)

    def test_offline_lookup_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'cve.db'
            with sqlite3.connect(p) as conn:
                conn.execute('CREATE TABLE cve(id TEXT, status TEXT, record BLOB)')
                conn.execute('CREATE TABLE kev(id TEXT, record TEXT)')
                conn.execute('INSERT INTO cve VALUES (?,?,?)',('CVE-2026-12345','Analyzed',zlib.compress(json.dumps({'descriptions':[{'lang':'en','value':'Sample'}]}).encode())))
                conn.execute('INSERT INTO kev VALUES (?,?)',('CVE-2026-12345',json.dumps({'product':'Example'})))
            self.assertTrue(threat.lookup('CVE-2026-12345',p)['knownExploited'])
            self.assertEqual(threat.lookup('CVE-2026-12345',p)['description'],'Sample')
            self.assertFalse(threat.lookup('CVE-2026-12346',p)['found'])
            for invalid in ['cve-2026-12345',"CVE-2026-12345' OR 1=1",[],None]:
                with self.assertRaises(ValueError):threat.lookup(invalid,p)
            with self.assertRaises(ValueError):
                operators.dispatch(Mock(),Mock(),'viewer','viewer',{'op':'threat_lookup','config':'CVE-2026-12345'},nullcontext,0)

    def test_stock_rules_only_known_protocols(self):
        base=dict(assets=[],catalog=[],training=[],approved=[],protocols=['dns','tls'])
        sensor.validate(base,ipaddress.ip_network('192.168.10.0/24'))
        for names in [['../other'],['dns','dns'],['not-a-protocol'],[1]]:
            with self.assertRaises(ValueError):
                sensor.validate(dict(base,protocols=names),ipaddress.ip_network('192.168.10.0/24'))

    def test_dns_block_only_reviewed_suffixes(self):
        nics={'eth0':'02:00:00:00:00:01','eth1':'02:00:00:00:00:02'}
        c=dict(wan='eth0',wanIP='192.0.2.10/24',gateway='192.0.2.1',lan='eth1',lanIP='192.168.10.1/24',
            macs=nics, nat=True,aliases={},rules=[],forwards=[],dns=['192.0.2.1'],
            advanced=dict(dnsBlock=['example.invalid']))
        router.validate(c,nics)
        self.assertIn('local-zone: "example.invalid." always_nxdomain',router.lan.settings(c)['dns'][1])
        for bad in ['home.arpa','gateway.home.arpa','x\nlocal-zone:','UPPER.example','*.example.invalid']:
            with self.assertRaises(ValueError):
                router.validate(dict(c,advanced={'dnsBlock':[bad]}),nics)
if __name__=='__main__':unittest.main()
