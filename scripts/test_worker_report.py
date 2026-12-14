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
