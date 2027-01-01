import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import threat

NOW=int(time.time())
def report():
    return [dict(id=key,count=100,sha256='a'*64,published=None if key=='tor' else NOW-60,
                 lastSync=NOW-30,lastAttempt=NOW-30,lastError=None) for key in threat.REPORT_SOURCES]

class ReportTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.file=Path(self.temp.name)/'report.json'
        self.addCleanup(patch.stopall)
        patch.object(threat,'REPORT',self.file).start()
        patch.object(threat.os.path,'ismount',return_value=True).start()
    def test_valid_report(self):
        rows=report();rows[0].update(name='<script>no</script>',state='Enforced',url='http://localhost/')
        rows[1]['lastError']='secret=fixture'
        threat.import_report(rows,NOW)
        saved=self.file.read_text()
        self.assertNotIn('<script>',saved)
        self.assertNotIn('secret=',saved)
        result=threat.workstation_sources()
        self.assertEqual(result['sources'][0]['state'],'Reported available')
        self.assertIn('Failed',result['sources'][1]['state'])
        self.assertEqual(result['sources'][-1]['state'],'Publication unknown')
        with patch.object(threat.time,'time',return_value=NOW+86400*8):
            self.assertEqual(threat.workstation_sources()['sources'][0]['state'],'Stale')
    def test_failures_preserve_snapshot(self):
        threat.import_report(report(),NOW);before=self.file.read_bytes()
        for choice in ('count','future','regress','conflict','duplicate','unknown','digest'):
            rows=report()
            if choice=='count':rows[0]['count']=999999999
            if choice=='future':rows[0]['lastAttempt']=NOW+1000
            if choice=='regress':rows[0]['lastSync']=NOW-31
            if choice=='conflict':rows[0]['sha256']='c'*64
            if choice=='duplicate':rows[1]['id']=rows[0]['id']
            if choice=='unknown':rows[0]['id']='custom'
            if choice=='digest':rows[0]['sha256']='invalid'
            with self.subTest(choice=choice),self.assertRaises(ValueError):threat.import_report(rows,NOW)
            self.assertEqual(self.file.read_bytes(),before)
    def test_missing_data_and_invalid_report(self):
        self.assertEqual(threat.workstation_sources()['sources'],[])
        rows=report();rows[0].update(count=None,sha256=None,published=None,lastSync=None,lastAttempt=None)
        threat.import_report(rows,NOW)
        self.assertEqual(threat.workstation_sources()['sources'][0]['state'],'Not synced')
        self.file.write_text('bad json')
        self.assertEqual(threat.workstation_sources()['sources'],[])
        with patch.object(threat.os.path,'ismount',return_value=False):
            with self.assertRaises(ValueError):threat.import_report(rows,NOW)
    def test_operator_authorization(self):
        import operators
        net=Mock(until=0);net.rpc.return_value={}
        alerts=Mock();request=dict(op='threat_report_import',config=report())
        with self.assertRaises(ValueError):operators.dispatch(net,alerts,'viewer','viewer',request,None,NOW)
        self.assertFalse(self.file.exists())
        net.until=1
        with self.assertRaises(ValueError):operators.dispatch(net,alerts,'admin','admin',request,None,NOW)
        self.assertFalse(self.file.exists())
        net.until=0
        self.assertEqual(operators.dispatch(net,alerts,'admin','admin',request,None,NOW)['role'],'admin')
        self.assertTrue(self.file.exists())
        net.rpc.assert_called_once_with({'op':'state'})
    def test_signing_fingerprint_read_only(self):
        import operators,hashlib
        operators.update_trust.cache_clear()
        with patch.object(operators.subprocess,'check_output',return_value=b'public-der-fixture') as cmd:
            result=operators.update_trust()
            self.assertEqual(result['sha256'],hashlib.sha256(b'public-der-fixture').hexdigest())
            self.assertIn('/trust.pem',cmd.call_args.args[0])
            self.assertEqual(operators.update_trust(),result)
            cmd.assert_called_once()
        operators.update_trust.cache_clear()
        with patch.object(operators.subprocess,'check_output',side_effect=OSError):
            self.assertIsNone(operators.update_trust()['sha256'])
        operators.update_trust.cache_clear()
    def test_symlink_report_read(self):
        other=self.file.with_name('other');other.write_text('{}')
        self.file.symlink_to(other)
        self.assertEqual(threat.workstation_sources()['sources'],[])

if __name__=='__main__':unittest.main()
