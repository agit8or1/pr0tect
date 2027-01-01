"""Installer presentation and destructive-action safety on disposable files."""
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE=Path(__file__).parent


class InstallerPresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.work=Path(cls.temp.name)
        for name in ('disk-blank','image-meter'):
            subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror','-o',str(cls.work/name),str(SOURCE/(name+'.c'))],check=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def meter(self,data,n):
        return subprocess.run([str(self.work/'image-meter'),str(n),'Test image'],input=data,capture_output=True)

    def test_meter_preserves_data_and_progress(self):
        data=b'example'*250000
        result=self.meter(data,len(data))
        self.assertEqual(result.returncode,0)
        self.assertEqual(hashlib.sha256(result.stdout).digest(),hashlib.sha256(data).digest())
        self.assertIn(b'100%',result.stderr)

    def test_meter_rejects_truncated_and_oversized(self):
        self.assertNotEqual(self.meter(b'a',2).returncode,0)
        extra=self.meter(b'abc',2)
        self.assertNotEqual(extra.returncode,0)
        self.assertEqual(extra.stdout,b'ab')

    def test_blank_scan_and_protected_tail(self):
        path=self.work/'disk.raw'
        with path.open('wb') as f:f.truncate(2*1024**3)
        def scan():return subprocess.run([str(self.work/'disk-blank'),str(path)],capture_output=True)
        result=scan()
        self.assertEqual(result.returncode,0)
        self.assertIn(b'100%',result.stdout)
        with path.open('r+b') as f:f.seek(-8,os.SEEK_END);f.write(b'preserve')
        self.assertEqual(scan().returncode,1)
        with path.open('rb') as f:f.seek(-8,os.SEEK_END);self.assertEqual(f.read(),b'preserve')

    def test_install_explicit_consent_only(self):
        for value,expected in ((b'yes\n',0),(b'y\n',0),(b'\n',1),(b'no\n',1),(b'',1),(b'YES!\n',1)):
            result=subprocess.run(['sh','-c','. "$1"; confirm_install /dev/disposable 2','sh',str(SOURCE/'install-confirm.sh')],input=value,capture_output=True)
            self.assertEqual(result.returncode,expected)
            self.assertIn(b'Only an explicit yes',result.stdout)
