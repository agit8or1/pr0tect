"""Historical service windows use bounded, approved, redacted metadata."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from lab_support import Account, save
from pr0tect import baseline
from pr0tect.access import Login
from pr0tect.monitor import Monitor
from pr0tect.profile import Invalid
from pr0tect.store import open_inventory

ROOT = Path(__file__).resolve().parents[1]
FIRST = ('2020-01-01T00:00:00Z', '2020-01-01T00:02:00Z')
SECOND = ('2020-01-01T00:02:00Z', '2020-01-01T00:04:00Z')


class BaselineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'one'
        account = Account(self.state)
        cm = account.open()
        self.store = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        save(self.store, (ROOT / 'examples/atlas.json').read_bytes())
        self.monitor = Monitor(self.store.save_policy(
            (ROOT / 'examples/portal-policy.json').read_bytes(), 0, 'Test routes'))

    def sample(self, minute, count, *, publish=False, **fields):
        event = (self.monitor.inspect(b'POST', b'/publish', [(b'content-type', b'application/json')],
                                      10, None) if publish else
                 self.monitor.inspect(b'GET', b'/preview', [], 0, None))
        event.update(profile_revision=1, status=200)
        event.update(fields)
        at = datetime(2020, 1, 1, 0, minute, tzinfo=timezone.utc)
        with patch('pr0tect.store.utcnow', return_value=at), self.store._write():
            for _ in range(count):
                self.store._event('portal', 'request', event)

    def test_worker_gap_invalidates_an_already_previewed_window(self):
        self.sample(0, 24)
        def exit_event(service, at, gap):
            with self.store._write():
                self.store._event(service, 'worker_exit', {'audit_gap_possible':gap}, at=at)
        exit_event('other', FIRST[0], True)
        exit_event('portal', FIRST[1], True)
        exit_event('portal', FIRST[0], False)
        plan = baseline.preview(self.store, 'portal', *FIRST)
        self.assertFalse(plan['sample']['incomplete_history'])
        exit_event('portal', FIRST[0], True)
        updated = baseline.preview(self.store, 'portal', *FIRST)
        self.assertTrue(updated['sample']['incomplete_history'])
        for snapshot in (plan, updated):
            with self.assertRaises(Invalid):
                baseline.approve(self.store, 'portal', *FIRST, 0, snapshot['sha256'], 'Review')
        self.assertIsNone(baseline.current(self.store,'portal'))

    def test_review_required_and_distribution_changes(self):
        self.sample(0, 12)
        self.sample(1, 12)
        first = baseline.preview(self.store, 'portal', *FIRST)
        self.assertIsNone(baseline.current(self.store, 'portal'))
        baseline.approve(self.store, 'portal', *FIRST, 0, first['sha256'], 'Owner verified the window')
        self.sample(2, 30, publish=True)
        second = baseline.preview(self.store, 'portal', *SECOND)
        self.assertCountEqual(second['changes'], ['route', 'method', 'size', 'requests_per_minute'])
        self.assertEqual(second['sample']['distributions']['requests_per_minute'], {'30': 1, '0': 1})
        self.assertEqual(baseline.current(self.store, 'portal')['revision'], 1)
        with self.assertRaises(Invalid):
            baseline.approve(self.store, 'portal', *SECOND, 0, second['sha256'], 'Outdated')
        approved = baseline.approve(self.store, 'portal', *SECOND, 1, second['sha256'], 'Reviewed changes')
        self.assertEqual(approved['previous_revision'], 1)
        self.assertEqual(baseline.current(self.store, 'portal')['revision'], 2)
        with self.assertRaises(Invalid):
            baseline.approve(self.store, 'portal', *SECOND, 1, second['sha256'], 'Repeat')

    def test_incomplete_changed_or_insufficient_evidence(self):
        self.sample(0, 19)
        self.sample(1, 1, status=503)
        self.sample(1, 1, matches=['WEB-001'])
        self.sample(1, 1, inspection='skipped')
        self.sample(1, 1, profile_revision=2)
        first = baseline.preview(self.store, 'portal', *FIRST)
        self.assertTrue(first['sample']['insufficient'])
        self.assertEqual(first['sample']['excluded'], {'match_or_error': 2, 'incomplete': 1, 'other_revision': 1})
        with self.assertRaises(Invalid):
            baseline.approve(self.store, 'portal', *FIRST, 0, first['sha256'], 'Small')
        self.sample(1, 2)
        with self.assertRaises(Invalid):
            baseline.approve(self.store, 'portal', *FIRST, 0, first['sha256'], 'Changed')
        self.sample(1, 1, lost_events=2)
        latest = baseline.preview(self.store, 'portal', *FIRST)
        self.assertTrue(latest['sample']['incomplete_history'])
        with self.assertRaises(Invalid):
            baseline.approve(self.store, 'portal', *FIRST, 0, latest['sha256'], 'Loss')
        self.assertIsNone(baseline.current(self.store, 'portal'))

    def test_scope_and_invalid_windows(self):
        viewer = Login('atlas', 'reader', 'synthetic viewer password')
        self.store.add_viewer(viewer)
        with open_inventory(self.state, viewer) as other:
            with self.assertRaises(Invalid):
                baseline.preview(other, 'portal', *FIRST)
            with self.assertRaises(Invalid):
                baseline.approve(other, 'portal', *FIRST, 0, '', 'Viewer')
        for start, end in [(FIRST[1], FIRST[0]), (FIRST[0], '2020-01-04T00:00:00Z'),
                           (FIRST[0], '2020-01-01T00:01:01Z')]:
            with self.assertRaises(Invalid):
                baseline.preview(self.store, 'portal', start, end)
        with self.assertRaises(Invalid):
            baseline.preview(self.store, 'other', *FIRST)
