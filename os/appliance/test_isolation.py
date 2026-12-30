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

    def test_invalid_renewal_withdraws_lease(self):
        env = dict(interface='eth1', ip='192.168.5.10', router='192.168.5.1',
                   subnet='255.255.255.0', lease='600')
        with tempfile.TemporaryDirectory() as tmp, patch.object(lease, 'STATE', Path(tmp)/'state'):
            for duration in ('59', '4294967296', '6_00', '+600'):
                with self.subTest(duration=duration):
                    lease.STATE.unlink(missing_ok=True)
                    lease.event('bound', env)
                    lease.event('renew', dict(env, lease=duration))
                    self.assertEqual(json.loads(lease.STATE.read_text()), {'lost': True})

    def test_wan_lease_host_boundaries(self):
        env = dict(ip='192.168.5.10', router='192.168.5.1', subnet='255.255.255.0', lease='60')
        for change in [dict(ip='192.168.5.0'), dict(ip='192.168.5.255'),
                       dict(router='192.168.5.10'), dict(router='192.168.5.0'),
                       dict(router='192.168.5.255'), dict(subnet='0.0.0.0')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                lease.parse(dict(env, **change))
        with patch.object(lease.time, 'monotonic', return_value=100):
            self.assertEqual(lease.parse(env)['expires'], 160)
            self.assertEqual(lease.parse(dict(env, lease='4294967295'))['expires'], 4294967395)

    def test_monitor_validates_unprivileged_record(self):
        addr, gw = '192.168.5.10/24', '192.168.5.1'
        record = dict(wanIP=addr, gateway=gw, expires=160)
        self.assertTrue(lease.current(record, addr, gw, 159.9))
        self.assertFalse(lease.current(record, addr, gw, 160))
        for change in [dict(expires=value) for value in (True, '200', float('nan'), float('inf'), 2**40)] + [
                dict(lost=True), dict(wanIP='192.168.5.20/24'), dict(gateway='192.168.5.2')]:
            with self.subTest(change=change):
                self.assertFalse(lease.current(dict(record, **change), addr, gw, 100))

    def test_dashboard_survives_missing_or_invalid_state(self):
        import edge
        config = dict(advanced=dict(dhcpWAN=True), wanIP='192.168.5.10/24', gateway='192.168.5.1')
        with tempfile.TemporaryDirectory() as tmp, patch.object(edge, 'LEASE', Path(tmp)/'state'), \
                patch.object(edge.subprocess, 'check_output', return_value=b''), \
                patch.object(edge.time, 'monotonic', return_value=100):
            self.assertEqual(edge.report(config)['lease'], 0)
            for raw in ['{', 'null', '[]', '{"expires": 300}', 'x'*1025]:
                edge.LEASE.write_text(raw)
                self.assertEqual(edge.report(config)['lease'], 0)
            edge.LEASE.write_text(json.dumps(dict(wanIP=config['wanIP'], gateway=config['gateway'], expires=145)))
            self.assertEqual(edge.report(config)['lease'], 45)
            self.assertNotIn('lease', edge.report({}))
