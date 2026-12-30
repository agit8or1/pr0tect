"""Fabricated values exercise only the report verifier; not lab evidence."""
import copy
import unittest

from capacity_evidence import EvidenceError
from recovery_evidence import assess
from recovery_isolated import driver_identity
from pr0tect.monitor import RULE_DIGEST


def fixture():
    meta = dict(at='2026-12-28T00:00:00Z', scope='local-loopback',
                python='fixture', tls='fixture', source_sha256=driver_identity(),
                rules=RULE_DIGEST, gateway_cpus=[0,1,2,3], origin_cpu=4,
                client_cpus=[5], warm=2, offered=260, measured_seconds=10,
                address_space_gib=8, journal='WAL', synchronous='FULL')
    row = dict(seconds=10, requests=2600, elapsed=10, rate=260,
               on_time=2500, window_completions=[2500], observed=2602,
               gaps=0, matches=0, errors=1, lost=0, connections=199,
               before=1350, after=1400, control=[403,200], mode='quarantined',
               rollback_ms=50, cpu_seconds=4, cpu_pct_of_four=10,
               peak_mib=100, start_lag_ms=[1,2,3],
               ms=dict(read=[1,2,3], json=[1,2,3], upload=[1,2,3]))
    return [meta, dict(copy.deepcopy(row), protocol='http/1.1'),
            dict(copy.deepcopy(row), protocol='h2')]


class RecoveryEvidenceTests(unittest.TestCase):
    def test_valid_budgets_do_not_grant_target_credit(self):
        report = assess(fixture(), current=True)
        self.assertTrue(report['source_match'])
        self.assertFalse(report['target_lab_verified'])
        self.assertEqual(report['verdict'], 'MEASURED BUDGETS MET')
        self.assertEqual(report['trials'][0]['late'], 100)
        self.assertEqual(report['trials'][0]['in_window_rate'], 250)

    def test_misses_preserved_with_correct_accounting(self):
        data = fixture()
        data[1].update(on_time=2499, window_completions=[2499], errors=2, lost=1,
                       gaps=1, control=[403,503], connections=198, rollback_ms=30000,
                       before=1100, after=1190, cpu_seconds=32, cpu_pct_of_four=80,
                       peak_mib=4097)
        data[2].update(rate=200, elapsed=13, cpu_seconds=4, cpu_pct_of_four=7.69)
        data[2].update(on_time=2000, window_completions=[2000])
        result = assess(data)
        self.assertEqual(result['verdict'], 'MISSED')
        self.assertEqual(set(result['trials'][0]['misses']), {
            'in-window throughput', 'response/audit integrity', 'control recovery',
            'connection count', 'rollback recovery time', 'rollback during background load',
            'average CPU', 'peak RSS'})
        self.assertEqual(set(result['trials'][1]['misses']),
                         {'drained throughput', 'in-window throughput'})
        self.assertFalse(result['target_lab_verified'])

    def test_independent_rounding_in_recovery(self):
        data = fixture()
        data[1].update(elapsed=10.000288, rate=259.992)
        self.assertEqual(assess(data, current=True)['verdict'], 'MEASURED BUDGETS MET')
        data[1]['rate'] = 259.991
        with self.assertRaises(EvidenceError):
            assess(data)

    def test_rejects_missing_extra_and_duplicate_rows(self):
        data = fixture()
        for changed in (data[:-1], data+[data[2]], [data[0], data[1], data[1]]):
            with self.assertRaises(EvidenceError):
                assess(changed)

    def test_rejects_forged_or_inconsistent_counts(self):
        for key, value in (('on_time', 2601), ('observed', 2603), ('on_time', True),
                           ('window_completions', [2501]), ('rate', 299),
                           ('cpu_pct_of_four', 1), ('rollback_ms', float('nan')),
                           ('ms', {'read': [0,1,2]}), ('after', 99999),
                           ('control', [403, True])):
            with self.subTest(key=key, value=value), self.assertRaises(EvidenceError):
                data = fixture()
                data[1][key] = value
                assess(data)

    def test_rejects_scope_or_source_mismatch(self):
        for key, value in (('scope','dedicated'), ('client_cpus',[1]),
                           ('address_space_gib', True), ('source_sha256', 'a'*64),
                           ('rules', '0'*64), ('at', '2026-12-28')):
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                data = fixture()
                data[0][key] = value
                assess(data, current=True)


if __name__ == '__main__':
    unittest.main()
