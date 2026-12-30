"""Use synthetic records for invalid/missing evidence, and actual published short records."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from capacity_evidence import PROFILES, ROOT, assess, completion_windows, load_report, source_identity


class CapacityEvidenceTests(unittest.TestCase):
    def fixture(self, profile='full'):
        # Fabricated evidence is only for parser/budget branch coverage. No lab claim.
        p = PROFILES[profile]
        meta = dict(profile=profile, scope='local-loopback', warm=p.warm, offered=p.offered,
                    address_space_gib=p.memory, gateway_cpus=list(range(p.cpus)), origin_cpu=p.cpus,
                    client_cpus=[p.cpus+1], journal='WAL', synchronous='FULL', at='2026-12-26T00:00:00Z',
                    python='fixture', tls='fixture', source_sha256=source_identity(),
                    rules=hashlib.sha256((ROOT/'pr0tect/web-rules-v2.json').read_bytes()).hexdigest())
        data = [meta]
        for proto in ('http/1.1', 'h2'):
            for trial in range(1,p.repeats+1):
                for enabled in (False, True):
                    total = p.seconds*p.offered
                    row = dict(protocol=proto, trial=trial, inspection=enabled, seconds=p.seconds,
                               requests=total, observed=total, gaps=0 if enabled else total,
                               lost=0, errors=0, matches=0, connections=p.connections, on_time=total,
                               elapsed=p.seconds, rate=p.offered, peak_mib=400,
                               cpu_seconds=p.seconds*p.cpus*.5, start_lag_ms=[1,2,3],
                               ms={key:[1,2,3] for key in ('read','json','upload')},
                               window_completions=[min(10,p.seconds-i)*p.offered
                                                   for i in range(0,p.seconds,10)])
                    row['cpu_pct_of_two' if p.cpus == 2 else 'cpu_pct_of_four'] = 50
                    data.append(row)
        return data

    def test_all_profiles_and_full_does_not_establish_target_lab(self):
        for name in PROFILES:
            with self.subTest(profile=name):
                result = assess(self.fixture(name),name,current=True)
                self.assertEqual(result['verdict'],'MEASURED BUDGETS MET')
                self.assertEqual(len(result['pairs']),PROFILES[name].repeats*2)
                self.assertTrue(result['source_match'])
                self.assertFalse(result['target_lab_verified'])
                self.assertTrue(result['windows_recorded'])
                self.assertTrue(all(t['worst_window_rate'] == PROFILES[name].offered for t in result['trials']))
        with self.assertRaises(ValueError):
            assess(self.fixture('smoke'),'full')

    def test_windows_boundary_and_early_timer(self):
        first = 100.0
        events = [99.999, 100, 109.999, 110, 119.999, 120, 124.999, 125, 125.001]
        self.assertEqual(completion_windows(events,first,25),[3,2,3])
        self.assertEqual(completion_windows([100,104,105],first,4),[2])

    def test_in_window_threshold_and_worst_window_is_diagnostic(self):
        data = self.fixture('full')
        row = data[2]
        # At the 250/s whole-interval boundary, one ten-second bin
        # falls below the average target; keep that visible as a diagnostic.
        row['window_completions'] = [2500]*90
        row['window_completions'][0] -= 20
        row['window_completions'][1] += 20
        row['on_time'] = 225000
        result = assess(data,'full')
        self.assertEqual(result['verdict'],'MEASURED BUDGETS MET')
        self.assertEqual(result['trials'][1]['worst_window_rate'],248)
        row['window_completions'][0] -= 1
        row['on_time'] -= 1
        result = assess(data,'full')
        self.assertEqual(result['verdict'],'MISSED')
        self.assertIn('in-window throughput',result['trials'][1]['misses'])
        self.assertNotIn('drained throughput',result['trials'][1]['misses'])

    def test_integrity_resources_latency_and_drained_rate_misses(self):
        data = self.fixture('smoke')
        row = data[2]
        row.update(observed=1039, lost=1, errors=1, matches=1, gaps=1, connections=199,
                   elapsed=5, rate=208, peak_mib=4096.1, cpu_seconds=15.01, cpu_pct_of_four=75.05)
        row['ms']['read'] = [1,7.001,18.001]
        result = assess(data,'smoke')
        self.assertEqual(result['verdict'],'MISSED')
        self.assertEqual(set(result['trials'][1]['misses']),{'connection count','response/audit integrity',
            'inspection accounting','drained throughput','average CPU','peak RSS'})
        self.assertEqual(result['pairs'][0]['misses'],['read p95','read p99'])
        self.assertFalse(result['target_lab_verified'])
        data = self.fixture('smoke')
        data[2]['ms']['read'] = [1,7,18]
        self.assertFalse(assess(data,'smoke')['findings'])

    def test_inconsistent_or_missing_evidence_rejected(self):
        cases = [('trial',2),('inspection',0),('connections',True),('on_time',1041),('observed',1041),
                 ('rate',260.1),('elapsed',3.9),('peak_mib',float('nan')),('cpu_pct_of_four',1),
                 ('window_completions',[1000,40]),('window_completions',[1039]),('window_completions',None),
                 ('ms',{'read':[1,3,2],'json':[1,2,3],'upload':[1,2,3]}),('start_lag_ms',[1,2,float('inf')])]
        for field,value in cases:
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = self.fixture('smoke')
                data[2][field] = value
                assess(data,'smoke')
        for field,value in [('scope','dedicated'),('gateway_cpus',[0,1,2,2]),('client_cpus',[0]),
                            ('warm',0),('at','2026-12-26'),('source_sha256','x')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = self.fixture('smoke')
                data[0][field] = value
                assess(data,'smoke')
        data = self.fixture('smoke')
        with self.assertRaises(ValueError):
            assess(data[:-1],'smoke')
        data[2] = copy.deepcopy(data[1])
        with self.assertRaises(ValueError):
            assess(data,'smoke')
        data = self.fixture('smoke')
        data[0]['source_sha256'] = 'a'*64
        with self.assertRaises(ValueError):
            assess(data,'smoke',current=True)

    def test_independent_rounding_does_not_reject_valid_duration(self):
        # Actual December 30 sample rounded both values independently.
        data = self.fixture('smoke')
        data[2].update(elapsed=4.003626, rate=259.764, cpu_seconds=8,
                       cpu_pct_of_four=round(100*8/(4*4.003626), 2))
        self.assertEqual(assess(data, 'smoke', current=True)['verdict'], 'MEASURED BUDGETS MET')
        # A rate another thousandth lower is outside the joint interval.
        data[2]['rate'] = 259.763
        with self.assertRaises(ValueError):
            assess(data, 'smoke')

    def test_published_evidence_and_cli_exit_codes(self):
        data = load_report(ROOT/'docs/session-capacity.jsonl')
        old = assess(data,'short')
        self.assertEqual(sum(bool(p['misses']) for p in old['pairs']),5)
        self.assertFalse(old['windows_recorded'])
        self.assertIsNone(old['source_match'])
        self.assertFalse(old['target_lab_verified'])
        self.assertTrue(assess(load_report(ROOT/'docs/compact-capacity.jsonl'),'small')['findings'])
        self.assertFalse(assess(load_report(ROOT/'docs/capacity-smoke-20261225.jsonl'),'smoke')['findings'])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'fixture.jsonl'
            data = self.fixture('smoke')
            def run():
                return subprocess.run([sys.executable,str(ROOT/'scripts/capacity_evidence.py'),str(path),
                                       '--profile','smoke','--verify-current'],capture_output=True,text=True)
            for expected in (0,2):
                if expected == 2:
                    data[2]['on_time'] = 999
                    data[2]['window_completions'] = [999]
                path.write_text('\n'.join(json.dumps(row) for row in data)+'\n')
                result = run()
                self.assertEqual(result.returncode,expected)
                self.assertFalse(json.loads(result.stdout)['target_lab_verified'])
            path.write_text('{"profile":"smoke","profile":"full"}\n')
            self.assertEqual(run().returncode,1)
            with self.assertRaises(ValueError):
                load_report(path)
            path.write_text('{"unexpected":NaN}\n')
            with self.assertRaises(ValueError):
                load_report(path)
            path.write_bytes(b'x'*(1024*1024+1))
            self.assertEqual(run().returncode,1)


if __name__ == '__main__':
    unittest.main()
