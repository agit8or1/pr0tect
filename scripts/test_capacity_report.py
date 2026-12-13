import unittest
from decimal import Decimal
import json
from xml.etree import ElementTree

from capacity_report import DOCS, chart, compare, diagnostic_table, load, tables, within


class CapacityReportTests(unittest.TestCase):
    def test_graph_and_tables_match_every_pair(self):
        pairs = compare(load())
        svg = chart(pairs)
        ElementTree.fromstring(svg)
        self.assertEqual((DOCS/'session-capacity.svg').read_text(), svg)
        self.assertIn(tables(pairs), (DOCS/'CAPACITY.md').read_text())

    def test_comparison_preserves_sign_and_inclusive_limits(self):
        data = load()
        data[1]['ms']['read'] = [1, 2.815, 11.987]
        data[2]['ms']['read'] = [1, 7.815, 26.987]
        data[1]['ms']['json'] = [1, 8, 30]
        data[2]['ms']['json'] = [1, 2, 3]
        diffs = compare(data)[0][3]
        self.assertEqual(diffs, [5, -6, 15, -27])
        self.assertTrue(within(diffs))
        for i, limit in enumerate((5, 5, 15, 15)):
            altered = diffs[:]
            altered[i] = Decimal(limit) + Decimal('0.001')
            self.assertFalse(within(altered))

    def test_missing_duplicate_or_unaccounted_readings_are_rejected(self):
        with self.assertRaises(ValueError):
            compare(load()[:-1])
        for field, value in [('inspection', False), ('protocol', 'h2'), ('gaps', 1),
                             ('lost', 1), ('errors', 1), ('observed', 7799), ('seconds', 15),
                             ('connections', 199), ('rate', 300), ('cpu_pct_of_four', 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = load()
                data[2][field] = value
                compare(data)

    def test_invalid_percentiles_are_rejected(self):
        for bad in ([1, 2], [1, 4, 3], [1, 2, float('inf')], [-10, 1, 2]):
            data = load()
            data[1]['ms']['upload'] = bad
            with self.assertRaises(ValueError):
                compare(data)

    def test_profile_sample_counts_and_published_timings(self):
        data = [json.loads(line) for line in (DOCS/'capacity-profile.jsonl').read_text().splitlines()]
        self.assertEqual(data[0]['source_sha256'], load()[0]['source_sha256'])
        self.assertIn(diagnostic_table(data), (DOCS/'CAPACITY.md').read_text())
        with self.assertRaises(ValueError):
            diagnostic_table(data[:-1])
        data[-1]['timing_ms']['inspect']['n'] -= 1
        with self.assertRaises(ValueError):
            diagnostic_table(data)

    def test_resource_and_load_summary(self):
        _, *rows = load()
        self.assertEqual(sum(row['requests'] for row in rows), 93600)
        self.assertEqual(min(row['rate'] for row in rows if row['inspection']), 259.967)
        self.assertEqual(round(max(row['peak_mib'] for row in rows), 1), 376.6)
        self.assertEqual(max(row['cpu_pct_of_four'] for row in rows), 20.47)
        self.assertEqual(sum(within(d) for *_, d in compare(load())), 1)

    def test_compact_profile_and_evidence(self):
        from capacity_report import paired_table
        data = [json.loads(line) for line in (DOCS/'compact-capacity.jsonl').read_text().splitlines()]
        pairs = compare(data, compact=True)
        self.assertEqual(sum(within(d) for *_, d in pairs), 2)
        self.assertEqual(sum(row['observed'] for row in data[1:]), 12480)
        self.assertIn(paired_table(pairs), (DOCS/'SIZING.md').read_text())
        with self.assertRaises(ValueError):
            compare(data)
        data[1]['connections'] = 200
        with self.assertRaises(ValueError):
            compare(data, compact=True)
