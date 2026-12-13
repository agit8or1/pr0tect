"""Check the fictional walkthrough independently of any gateway."""
import unittest
from datetime import datetime, timedelta, timezone

from pilot_example import Build, Event, compare_policies, example, look_back


class PilotExampleTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 12, 7, tzinfo=timezone.utc)
        self.mid = self.start + timedelta(hours=1)
        self.end = self.mid + timedelta(hours=1)
        self.query = dict(tenant='A', service='portal', start=self.start, end=self.end,
                          version='one', route='edit', method='POST')
        self.record = Event('A', 'portal', '1', self.start, 'edit', 'POST')
        self.build = Build('A', 'portal', self.start, self.mid, 'one')

    def test_report_matches_walkthrough(self):
        result = example()
        self.assertEqual(result['history']['leads'], 2)
        self.assertEqual(result['history']['first'], '2026-12-08T14:10:00+00:00')
        self.assertEqual(result['history']['unevaluable'], {'missing_method': 10})
        self.assertEqual(result['simulation'], dict(newly_denied=2, newly_allowed=1,
                                                   unchanged=987, unevaluable=10))
        self.assertEqual(sum(result['simulation'].values()), result['sample_size'])

    def test_scope_and_duplicates(self):
        events = [Event('B', 'portal', '1', self.start, 'edit', 'POST'),
                  Event('A', 'other', '2', self.start, 'edit', 'POST'),
                  self.record, self.record]
        result = look_back(events, [self.build], **self.query)
        self.assertEqual(result['leads'], 1)
        self.assertEqual(result['unevaluable'], {})
        with self.assertRaises(ValueError):
            look_back(events, [self.build], **dict(self.query, tenant=''))

    def test_conflicting_replay(self):
        changed = Event('A', 'portal', '1', self.start, 'edit', 'GET')
        with self.assertRaisesRegex(ValueError, 'Conflicting event'):
            look_back([self.record, changed], [self.build], **self.query)

    def test_version_at_event_and_exclusive_end(self):
        events = [self.record, Event('A', 'portal', '2', self.mid, 'edit', 'POST'),
                  Event('A', 'portal', '3', self.end, 'edit', 'POST')]
        builds = [self.build, Build('A', 'portal', self.mid, self.end, 'two')]
        result = look_back(events, builds, **self.query)
        self.assertEqual(result['leads'], 1)
        self.assertEqual(result['unevaluable'], {})

    def test_unknown_inventory_and_incomplete_requests(self):
        other = Build('B', 'portal', self.start, self.mid, 'one')
        conflict = Build('A', 'portal', self.start, self.mid, 'two')
        for builds in ([other], [self.build, conflict]):
            result = look_back([self.record], builds, **self.query)
            self.assertEqual(result['unevaluable'], {'missing_or_conflicting_inventory': 1})
            self.assertIsNone(result['first'])
        incomplete = Event('A', 'portal', '4', self.start, 'edit', None)
        counts = compare_policies([incomplete], set(), set(), tenant='A', service='portal')
        self.assertEqual(counts['unevaluable'], 1)
