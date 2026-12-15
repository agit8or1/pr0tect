"""Keep the published trial table tied to the recorded counters and timings."""
import json
from pathlib import Path
import unittest


DOCS = Path(__file__).resolve().parents[1] / 'docs'


class WorkerReport(unittest.TestCase):
    def test_published_measurements(self):
        data = json.loads((DOCS/'worker-capacity.json').read_text())
        report = (DOCS/'WORKERS.md').read_text()
        self.assertEqual(data['latency_percentiles'], [50, 95, 99])
        self.assertEqual([s['series'] for s in data['series']], ['A', 'B', 'C'])
        total = 0
        for study in data['series']:
            self.assertIn('/commit/'+study['revision'], report)
            workers = []
            for group in study['trials']:
                env = group['environment']
                self.assertEqual(len(env['gateway_cpus']), 6)
                self.assertEqual(len(set(env['gateway_cpus'] + env['client_cpus'] + [env['origin_cpu']])), 9)
                for m in group['measurements']:
                    n = m['workers']
                    workers.append(n)
                    self.assertEqual(m['requests'], m['offered'] * m['seconds'])
                    self.assertEqual(m['connections_by_worker'], [m['connections']//n]*n)
                    self.assertEqual(m['committed_by_worker'], [m['requests']//n]*n)
                    self.assertEqual(sum(m['committed_by_worker']), m['requests'])
                    self.assertEqual([m[k] for k in ('gaps', 'write_errors', 'rejected', 'findings')], [0]*4)
                    p99 = [m['ms'][kind][2] for kind in ('read', 'json', 'upload')]
                    fields = [study['series'], n, m['connections_by_worker'][0], m['offered'],
                              m['rate'], *p99, m['summed_peak_mib'], m['cpu_seconds']]
                    self.assertIn('| '+' | '.join(map(str, fields))+' |', report)
                    total += m['requests']
            self.assertEqual(workers, [10, 40] if study['series']=='C' else [1, 2, 4, 10, 40])
        self.assertEqual(total, 79200)
        self.assertIn(f'{total:,} corresponding audit commits', report)


class WorkerComparison(unittest.TestCase):
    def setUp(self):
        fixture = json.loads((DOCS/'worker-capacity.json').read_text())['series'][-1]['trials'][0]
        self.rows = [fixture['environment'],*fixture['measurements']]

    def test_comparison_uses_per_workflow_percentiles(self):
        from target_capacity import worker_comparison
        result = worker_comparison(self.rows)
        self.assertEqual(result['gateway_cpus'],6)
        diff = result['delta_40_minus_10']
        for field in ('read','json','upload'):
            self.assertEqual(diff['ms'][field],
                             [round(b-a,3) for a,b in zip(self.rows[1]['ms'][field],self.rows[2]['ms'][field])])

    def test_incomplete_evidence_rejected(self):
        from copy import deepcopy
        from target_capacity import worker_comparison
        for key,value in [('workers',39),('gaps',1),('write_errors',1),('connections_by_worker',[10]*39),
                          ('committed_by_worker',[200]*39),('cpu_seconds',float('nan')),
                          ('rate',500),('start_lag_ms',[1,0,2])]:
            rows=deepcopy(self.rows)
            rows[2][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                worker_comparison(rows)


class RetainedHistory(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        self.result = dict(reconnected=10,committed=1190,policy_revision=1,profile_revision=1,
                           recovery_ms=302)
        meta = dict(pool_id='isolated',worker=1,policy_revision=1)
        events = [dict(kind='worker_recovered',metadata=dict(meta,generation=2,recovery_ms=302)),
                  dict(kind='worker_exit',metadata=dict(meta,generation=1,interrupted=10,audit_gap_possible=True))]
        self.inv = SimpleNamespace(events=lambda *a,**kw:dict(events=events),tenant='example',_db=Mock())
        self.rows = [dict(worker=1 if i<10 else 1+i%40,generation=2 if i<10 else 1,
                          policy_revision=1,profile_revision=1,status=200,lost_events=0,matches=[],gaps=[])
                     for i in range(1000)]

    def check(self,rows):
        from worker_recovery_lab import reopened
        self.inv._db.execute.return_value.fetchall.return_value=[(json.dumps(r),) for r in rows]
        return reopened(self.inv,self.result)

    def test_retention_and_generation(self):
        self.assertEqual(self.check(self.rows)['replacement_commits'],10)
        with self.assertRaises(RuntimeError):
            self.check(self.rows[:-1])
        for field,value in [('generation',1),('worker',41),('policy_revision',2),('lost_events',1),
                            ('gaps',['inspection']),('status',500)]:
            with self.subTest(field=field),self.assertRaises(RuntimeError):
                self.check([{**self.rows[0],field:value},*self.rows[1:]])
