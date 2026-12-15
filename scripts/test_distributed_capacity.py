"""Local checks for the private three-guest runner. No SSH or external hosts."""
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

import distributed_capacity as runner
from capacity_report import load


def guests():
    return {name:dict(boot=name,limits=dict(cpu=4,ram=7),revision='a'*40,package_sha256='b'*64,
                      driver_sha256='c'*64,rules='rules',python='3.12',tls='test',affinity=[2,3,4,5])
            for name in ('client','gateway','origin')}


class Distributed(unittest.TestCase):
    def test_distinct_private_guests_only(self):
        front,back = '10.0.0.1','10.0.0.2'
        runner.endpoints(front,back,False)
        for bad in ('127.0.0.1','0.0.0.0','192.0.2.50','test.example','::1',front,'-oOption=test'):
            with self.assertRaises((RuntimeError,ValueError)):
                runner.endpoints(front,bad,False)
        with self.assertRaises(RuntimeError):
            runner.endpoints(front,back,True)

    def test_local_cannot_generate_full_report(self):
        with self.assertRaises(RuntimeError):
            runner.run('full',None,'127.0.0.1','127.0.0.1',local=True)

    def test_host_checks_and_sanitized_output(self):
        result = runner.verify_hosts(guests(),False)
        self.assertNotIn('boot',json.dumps(result))
        for field,value in [('boot','client'),('affinity',[1,2]),('limits',dict(cpu=8,ram=8)),
                            ('limits',dict(cpu=4,ram=2)),('python','other'),('rules','other'),
                            ('package_sha256','other'),('revision','other'),('driver_sha256','other')]:
            hosts = guests()
            hosts['gateway'][field] = value
            with self.assertRaises(RuntimeError):
                runner.verify_hosts(hosts,False)

    def test_server_demands_client_certificate(self):
        ca,server,client = runner.pair(runner.lab.HOST)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            ctx = runner.server_context(root,dict(ca=ca,server=server),['h2'])
            self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
            self.assertEqual((root/'identity.pem').stat().st_mode & 0o777,0o600)
            self.assertNotIn('PRIVATE KEY',ca)
            self.assertNotEqual(client,server)

    def test_ssh_uses_pinned_host_and_no_forwarding(self):
        with patch.object(runner.subprocess,'Popen') as process:
            with self.assertRaisesRegex(RuntimeError,'stop fixture'):
                with runner.launch('10.0.0.1',False):
                    raise RuntimeError('stop fixture')
            args = process.call_args.args[0]
            self.assertIn('-oStrictHostKeyChecking=yes',args)
            self.assertIn('-oClearAllForwardings=yes',args)
            self.assertIn('-oBatchMode=yes',args)
            self.assertEqual(args[-1],runner.CONTROL)

    def test_baseline_must_also_meet_budget(self):
        rows = load()
        baseline = next(r for r in rows[1:] if not r['inspection'] and r['trial']==1 and r['protocol']=='http/1.1')
        baseline['peak_mib'] = 4100
        pair = runner.summary(rows,False)['pairs'][0]
        self.assertFalse(pair['limits']['memory'])
        self.assertFalse(pair['met'])

    def test_missing_worker_response_aborts(self):
        from io import BytesIO
        from types import SimpleNamespace
        for invalid in (b'', b'{"ready":true}', b' '*16384+b'\n'):
            with self.assertRaises(RuntimeError):
                runner.Channel(SimpleNamespace(stdout=BytesIO(invalid))).recv()


class RecoveryChecks(unittest.TestCase):
    @staticmethod
    def rows():
        return [dict(protocol=protocol,seconds=10,control=[403,200],connections=199,background=2600,
                     observed=2602,lost=0,gaps=0,errors=1,mode='quarantined',before=1301,
                     after=1400,rate=260,rollback_ms=100) for protocol in ('http/1.1','h2')]

    def test_requires_both_protocols_and_uninterrupted_load(self):
        self.assertTrue(runner.rollback.summarize(self.rows(),10))
        with self.assertRaises(RuntimeError):
            runner.rollback.summarize(self.rows()[:1],10)
        for key,value in [('protocol','h2'),('gaps',1),('lost',1),('mode','enforce'),
                          ('connections',198),('observed',2601),('control',[200,200]),
                          ('before',1200),('after',2602),('errors',2),('rate',float('nan'))]:
            rows=self.rows()
            rows[0][key]=value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                runner.rollback.summarize(rows,10)

    def test_performance_misses_remain_reportable(self):
        for key,value in [('rate',249.99),('rollback_ms',30001)]:
            rows=self.rows()
            rows[1][key]=value
            self.assertFalse(runner.rollback.summarize(rows,10))

    def test_short_capture_cannot_count_as_full_recovery(self):
        rows=self.rows()
        with self.assertRaises(RuntimeError):
            runner.rollback.summarize(rows,45)
        for r in rows:
            r.update(seconds=45,background=11700,observed=11702,rollback_ms=30000)
        self.assertTrue(runner.rollback.summarize(rows,45))

    def test_only_valid_state_transitions(self):
        from types import SimpleNamespace
        for mode,command in [('monitor','rollback'),('enforce','promote'),('quarantined','rollback')]:
            with self.assertRaises(RuntimeError):
                runner.rollback.change(SimpleNamespace(state={'mode':mode}),command)
