import tempfile
import unittest
from pathlib import Path
import suricata_review as r

class Rules(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.source=self.root/'src';self.source.mkdir()
        self.path=self.source/'local.rules'
        self.path.write_text('alert tcp any any -> any 80 (msg:"Fixture; test"; sid:1000001; rev:1;)\n'
            'drop tcp any any -> any 80 (msg:"Not passive"; sid:1000002;)\n'
            'alert tcp any any -> any 80 (msg:"Not allowed"; lua:fixture.lua; sid:1000003;)\n'
            '# alert tcp any any -> any 80 (sid:1000004;)\n'
            'alert udp any any -> any 53 (msg:"Fixture DNS"; sid:1000005; rev:1;)\n')
    def test_inventory(self):
        data,rules=r.inventory(self.source)
        self.assertEqual(data['local']['active'],4)
        self.assertEqual(data['local']['eligible'],2)
        self.assertEqual(data['local']['commented'],1)
        self.assertEqual(data['local']['excluded'],2)
    def test_export(self):
        output=self.root/'candidate.rules'
        result=r.export(self.source,output,['local'],[1000005])
        self.assertEqual(result['count'],1)
        self.assertIn('sid:1000001',output.read_text())
        self.assertNotIn('sid:1000002',output.read_text())
        with self.assertRaises(FileExistsError):r.export(self.source,output,['local'],[])
        with self.assertRaises(ValueError):r.export(self.source,self.root/'bad.rules',['missing'],[])
    def test_reject_duplicate(self):
        with self.path.open('a') as f:f.write('alert ip any any -> any any (sid:1000001;)\n')
        with self.assertRaises(ValueError):r.inventory(self.source)
    def test_reject_ambiguous(self):
        for body in ('msg:"unclosed; sid:1000001;','sid:1000001; sid:1000002;','sid:1000001'):
            self.path.write_text('alert ip any any -> any any ('+body+')\n')
            with self.assertRaises(ValueError):r.inventory(self.source)
    def test_symlink(self):
        (self.source/'linked.rules').symlink_to(self.path)
        with self.assertRaises(OSError):r.inventory(self.source)

if __name__=='__main__':unittest.main()
