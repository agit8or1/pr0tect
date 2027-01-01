import copy
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sync_intel as s

NOW=int(dt.datetime(2026,12,31,20,tzinfo=dt.timezone.utc).timestamp())
DAY='2026-12-31'
def cisa(count=1,when=NOW):
    row=dict(cveID='CVE-2026-12345',vendorProject='Fixture',product='Sample',
             vulnerabilityName='Synthetic test',dateAdded=DAY,requiredAction='Patch',
             dueDate='2027-01-15')
    return json.dumps(dict(dateReleased=dt.datetime.fromtimestamp(when,dt.timezone.utc).isoformat(),
                           vulnerabilities=[row],count=count)).encode()
def drop(net='8.8.8.0/24',when=NOW):
    return ('\n'.join(map(json.dumps,[dict(cidr=net,sblid='SBL123'),
          dict(timestamp=when,copyright='Fixture ©',type='metadata')]))+'\n').encode()
def feodo(addresses=('8.8.8.8',),count=None):
    return ('# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended) #\n'
            '# Last updated: 2026-12-31 19:59:00 UTC #\n# DstIP\n'+'\n'.join(addresses)
            +'\n# END '+str(len(addresses) if count is None else count)+' entries\n').encode()

class Parser(unittest.TestCase):
    def test_kev(self):
        at,records,_=s.parse('kev',cisa(),NOW)
        self.assertEqual(at,NOW)
        self.assertEqual(set(records),{'CVE-2026-12345'})
        for bad in (cisa(2),cisa(when=NOW+301),b'{"count":1,"count":2}',b'{}',b'\xff'):
            with self.subTest(bad=bad),self.assertRaises(ValueError):s.parse('kev',bad,NOW)
    def test_drop(self):
        self.assertEqual(set(s.parse('drop4',drop(),NOW)[1]),{'8.8.8.0/24'})
        self.assertEqual(set(s.parse('drop6',drop('2001:4860::/32'),NOW)[1]),{'2001:4860::/32'})
        for bad in (drop('::/0'),drop('10.0.0.0/8'),drop('224.0.0.0/8'),
                    drop('8.8.8.8/24'),drop('2001:4860::/32'),drop().splitlines()[0]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):s.parse('drop4',bad,NOW)
    def test_drop_duplicates_preserve_provenance(self):
        raw=drop().splitlines()
        duplicate=json.dumps(dict(cidr='8.8.8.0/24',sblid='SBL456')).encode()
        _,records,meta=s.parse('drop4',b'\n'.join([raw[0],duplicate,raw[0],raw[1]]),NOW)
        self.assertEqual(records,{'8.8.8.0/24':['SBL123','SBL456']})
        self.assertEqual(meta['sourceRows'],3)
    def test_tor(self):
        raw='\n'.join('8.8.8.'+str(i) for i in range(1,11)).encode()
        published,records,meta=s.parse('tor',raw,NOW)
        self.assertIsNone(published)
        self.assertEqual(len(records),10)
        self.assertFalse(meta['publicationKnown'])
        with self.assertRaises(ValueError):s.parse('tor',b'8.8.8.8',NOW)
        with self.assertRaises(ValueError):s.parse('tor',raw+b'\n10.0.0.1',NOW)
    def test_feodo(self):
        self.assertEqual(s.parse('feodo',feodo(),NOW)[1],{'8.8.8.8/32':'Botnet C2'})
        self.assertEqual(s.parse('feodo',feodo(()),NOW)[1],{})
        for bad in (feodo(count=2),feodo(('8.8.8.8','8.8.8.8')),
                    feodo(('127.0.0.1',)),feodo(('8.8.8.0/24',)),b'<html>oops</html>'):
            with self.subTest(bad=bad),self.assertRaises(ValueError):s.parse('feodo',bad,NOW)
    def test_limits(self):
        with self.assertRaises(ValueError):s.parse('feodo',b'x'*(s.MIB+1),NOW)
        with self.assertRaises(ValueError):s.parse('kev',b'',NOW)

class Scheduler(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def row(self,source,now=NOW):
        return next(r for r in s.status(self.root,now) if r['id']==source)
    def test_no_data_not_zero(self):
        self.assertEqual(self.row('drop4')['state'],'Unavailable')
        self.assertIsNone(self.row('drop4')['count'])
    def test_independent_schedule_and_retention(self):
        calls=[]
        def fetch(source):
            calls.append(source)
            return cisa()
        s.sync(self.root,'kev',NOW,fetch)
        before=(self.root/'kev.json').read_bytes()
        s.sync(self.root,'kev',NOW+60,fetch)
        self.assertEqual(calls,['kev'])
        def invalid(source):
            calls.append(source)
            return cisa(count=2)
        s.sync(self.root,'kev',NOW+3600,invalid)
        self.assertEqual(before,(self.root/'kev.json').read_bytes())
        row=self.row('kev',NOW+3600)
        self.assertIn('Failed',row['state'])
        self.assertEqual(row['count'],1)
        self.assertEqual(row['lastSync'],NOW)
        self.assertEqual(row['nextSync'],NOW+3900)
        s.sync(self.root,'kev',NOW+3800,fetch)
        self.assertEqual(len(calls),2)
        s.sync(self.root,'kev',NOW+3900,fetch)
        self.assertEqual(len(calls),3)
        self.assertEqual(self.row('kev',NOW+3900)['lastSync'],NOW+3900)
        self.assertEqual(self.row('kev',NOW+86400*8)['state'],'Stale')
        s.sync(self.root,'drop4',NOW,lambda _:drop())
        self.assertEqual(self.row('drop4')['count'],1)
    def test_old_or_conflicting(self):
        s.sync(self.root,'drop4',NOW,lambda _:drop())
        before=(self.root/'drop4.json').read_bytes()
        for raw in (drop(when=NOW-1),drop('9.9.9.0/24')):
            s.sync(self.root,'drop4',NOW+10,lambda _:raw,force=True)
            self.assertEqual((self.root/'drop4.json').read_bytes(),before)
            self.assertIn('Failed',self.row('drop4')['state'])
    def test_fetch_failure(self):
        def broken(_):raise TimeoutError('fixture unavailable')
        s.sync(self.root,'feodo',NOW,broken)
        self.assertEqual(self.row('feodo')['state'],'Failed')
        self.assertIsNone(self.row('feodo')['count'])
        self.assertEqual(self.row('feodo')['nextSync'],NOW+300)
    def test_symlink_rejected(self):
        target=self.root/'real';target.write_text('{}')
        (self.root/'kev.json').symlink_to(target)
        with self.assertRaises(OSError):s.read(self.root/'kev.json')
    def test_tor_publication_unknown(self):
        raw='\n'.join('8.8.8.'+str(i) for i in range(1,11)).encode()
        s.sync(self.root,'tor',NOW,lambda _:raw)
        row=self.row('tor');self.assertIsNone(row['published']);self.assertEqual(row['state'],'Publication unknown')
        self.assertEqual(self.row('tor',NOW+2000)['state'],'Stale')
    def test_no_redirect(self):
        with self.assertRaises(ValueError):s.NoRedirect().redirect_request(None,None,None,None,None)

if __name__=='__main__':unittest.main()
