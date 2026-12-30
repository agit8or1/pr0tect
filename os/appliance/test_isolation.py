"""Privilege and lease handling regression tests. Never change host network settings."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import isolate
import lease


class DHCPChecks(unittest.TestCase):
    def test_read_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'state'
            p.write_bytes(b'ok')
            self.assertEqual(isolate.read(p,2),b'ok')
            with self.assertRaises(ValueError):
                isolate.read(p,1)
            symlink=p.with_name('alias')
            symlink.symlink_to(p)
            with self.assertRaises(OSError):
                isolate.read(symlink,2)
            pipe=p.with_name('pipe')
            os.mkfifo(pipe)
            with self.assertRaises(ValueError):
                isolate.read(pipe,2)

    def test_lease_lost_or_changed(self):
        env=dict(interface='eth1',ip='192.168.5.10',router='192.168.5.1',subnet='255.255.255.0',lease='600')
        with tempfile.TemporaryDirectory() as tmp,patch.object(lease,'STATE',Path(tmp)/'state'):
            for action in ['renew','nak','deconfig']:
                lease.STATE.unlink(missing_ok=True)
                lease.event('bound',env)
                lease.event('renew',env)
                self.assertEqual(json.loads(lease.STATE.read_text())['wanIP'],'192.168.5.10/24')
                lease.event(action,dict(env,router='192.168.5.2'))
                self.assertEqual(json.loads(lease.STATE.read_text()),{'lost':True})
                lease.event('bound',env)
                self.assertEqual(json.loads(lease.STATE.read_text()),{'lost':True})

    def test_reject_privileged_process(self):
        status='Uid: 65530 65530 65530 65530\nNoNewPrivs: 1\nCapBnd: 2400'
        with patch.object(Path,'read_text',return_value=status) as read:
            self.assertTrue(isolate.check(1,isolate.SERVER))
            self.assertFalse(isolate.check(1,isolate.RELAY))
            for bad in [status.replace('2400','3400'),status.replace('65530','0'),status.replace('Privs: 1','Privs: 0')]:
                read.return_value=bad
                self.assertFalse(isolate.check(1,isolate.SERVER))
