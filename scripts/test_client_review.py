import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pr0tect.service_checks import Observation
from scripts.client_review import read, review, template


def sample(product):
    obs = Observation(product, '15.2', '10.0', 'initial')
    obs.finish('stopped')
    return dict(service='example', observation=obs.snapshot(), gateway='a'*40)


def completed(report):
    results = template(report)
    for path in ('direct', 'proxied'):
        for key in results[path]:
            results[path][key] = 'pass'
    return results


class ClientReview(unittest.TestCase):
    def test_exchange(self):
        report = sample('exchange')
        counts = report['observation']['workflows']
        for key, group in counts.items():
            group['redirect' if key in ('sign_in', 'sign_out') else 'success'] = 1
        self.assertEqual(review(report, completed(report))['traffic_gaps'],
                         ['sync_post.insufficient_responses'])
        counts['sync_post']['success'] += 1
        results = completed(report)
        decision = review(report, results)
        self.assertFalse(decision['native_verified'])
        self.assertEqual(decision['status'], 'needs independent review')
        results['proxied']['message_readback'] = 'fail'
        self.assertEqual(review(report, results)['possible_regressions'], ['message_readback'])
        counts['owa']['denied'] += 1
        with self.assertRaises(ValueError):
            review(report, results)
        self.assertIn('owa.denied', review(report, completed(report))['traffic_gaps'])

    def test_rd(self):
        report = sample('rd')
        obs = report['observation']
        obs.update(elapsed_seconds=3700)
        counts = obs['transport']
        counts.update(opened=2, closed=1, active=1, bidirectional=2, longest_seconds=3600, udp_sent=2)
        decision = review(report, completed(report))
        self.assertEqual(decision['traffic_gaps'], ['session_over_one_hour', 'udp'])
        counts.update(longest_seconds=3601, udp_received=1)
        self.assertEqual(review(report, completed(report))['traffic_gaps'], [])
        self.assertEqual(len(review(report, template(report))['missing']), 10)
        counts.update(active=2)
        with self.assertRaises(ValueError):
            template(report)

    def test_reject_wrong_run_and_unknown_fields(self):
        report = sample('rd')
        with self.assertRaises(ValueError):
            review(report, completed(sample('rd')))
        for changes in (dict(native_verified=True), dict(state='observing'), dict(state='policy changed'),
                        dict(elapsed_seconds=True), dict(headers='private'), dict(client_version='unknown')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                template(dict(report, observation=dict(report['observation'], **changes)))
        for value in ('yes', True, None, []):
            results = completed(report)
            results['direct']['udp'] = value
            with self.assertRaises(ValueError):
                review(report, results)

    def test_reject_duplicate_or_large_input(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)/'sample'
            for raw in ('{"x":1,"x":2}', ' '*65536+'{}'):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    read(path)
