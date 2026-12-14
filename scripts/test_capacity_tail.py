"""Validate the cross-process join and the published diagnostic tables."""
from copy import deepcopy
import unittest

from capacity_tail import correlate
from timing_report import DOCS, load, recovery_table, tail_table


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.client = {9:[('read',0,1,6),('read',6,7,17)]}
        self.trace = {9:[
            dict(inspection=2,inspected=3,upstream=3,returned=5,audit=6,committed=9),
            dict(inspection=10,inspected=11,upstream=12,returned=15,audit=17,committed=25)]}

    def test_only_prior_commit_can_block_the_next_request(self):
        joined = correlate(self.client,(self.trace,[(5,8),(11,12),(16,30)]),2)
        result = joined['read']
        self.assertEqual(result['requests'],2)
        self.assertEqual(result['slowest'],1)
        self.assertEqual(result['mean_ms'],dict(total=11000,dispatch_lag=1000,
            before_inspection=3000,inspection=1000,upstream=3000,other=3000,
            prior_audit_overlap=2000,loop_overlap=3000))

    def test_connection_keys_and_counts_must_match(self):
        for data,n in [({10:self.trace[9]},2),({9:self.trace[9][:1]},2),(self.trace,3)]:
            with self.assertRaises(ValueError):
                correlate(self.client,(data,[]),n)

    def test_inconsistent_clocks_are_rejected(self):
        for key,value in [('inspection',5),('upstream',16),('returned',18),('audit',14),
                          ('committed',float('nan'))]:
            traces = deepcopy(self.trace)
            traces[9][1][key] = value
            with self.assertRaises(ValueError):
                correlate(self.client,(traces,[]),2)
        with self.assertRaises(ValueError):
            correlate(self.client,(self.trace,[(4,6),(5,7)]),2)

    def test_checked_profile_and_recovery(self):
        doc = (DOCS/'CAPACITY.md').read_text()
        profile = load('capacity-tail.jsonl')
        recovery = load('rollback-load.jsonl')
        self.assertIn(tail_table(profile),doc)
        self.assertIn(recovery_table(recovery),doc)
        self.assertEqual(sum(row['observed'] for row in recovery),5204)

    def test_reject_incomplete_or_inconsistent_evidence(self):
        profile = load('capacity-tail.jsonl')
        profile[1]['tail']['read']['mean_ms']['inspection'] += 1
        with self.assertRaises(ValueError):
            tail_table(profile)
        for field,value in [('lost',1),('gaps',1),('control',[200,200]),('after',2602),
                            ('rollback_ms',30000),('observed',2601)]:
            rows = load('rollback-load.jsonl')
            rows[0][field] = value
            with self.assertRaises(ValueError):
                recovery_table(rows)
