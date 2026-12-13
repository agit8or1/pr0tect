"""Review synthetic method changes with models, deployment and network access absent."""
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from lab_support import Account, save
from pr0tect.__main__ import arguments, execute
from pr0tect.access import Login
from pr0tect.advisories import refresh
from pr0tect.exposure import review
from pr0tect.monitor import ruleset
from pr0tect.policy import METHODS
from pr0tect.profile import Invalid
from pr0tect.simulation import preview
from pr0tect.store import open_inventory, stamp, utcnow

EXAMPLES = Path(__file__).resolve().parents[1] / 'examples'


class SimulationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'state'
        session = Account(self.state).open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        profile = json.loads((EXAMPLES / 'atlas.json').read_bytes())
        profile['observations'][0].update(ecosystem='Go', package='example.org/atlas/portal',
                                          observed_at=stamp(utcnow()))
        save(self.inv, json.dumps(profile).encode())
        policy = json.loads((EXAMPLES / 'portal-policy.json').read_bytes())
        for path in ('/login', '/upload'):
            policy['routes'].append(dict(path=path, methods=['POST'], content_types=[], max_bytes=64000))
        self.policy = json.dumps(policy).encode()
        self.inv.save_policy(self.policy, 0, 'Synthetic workflows')
        refresh(self.inv, 'vendor', 'osv', 'Fictional', EXAMPLES / 'atlas-osv.json')
        result = review(self.inv, 'portal', 'LAB-2099-1', save=True)
        self.id = result['review_id']
        self.draft = execute(arguments(['rule-draft', 'portal', self.id, '/preview',
                                        '--methods', 'GET', 'POST', '--expires',
                                        stamp(utcnow() + timedelta(hours=1))]), self.inv)
        self.raw = json.dumps(self.draft).encode()
        self.file = self.state / 'candidate.json'
        self.file.write_bytes(self.raw)
        self.version = ruleset()['version']

    def record(self, method, service='portal', **changes):
        row = dict(route='/preview', method=method, mode='monitor', ruleset=self.version,
                   profile_revision=1, policy_revision=1, inspection='metadata_only', gaps=[])
        self.inv._event(service, 'request', dict(row, **changes))

    def test_pilot_counts_method_workflows_and_no_side_effects(self):
        with self.inv._write():
            for method, count in [('GET', 987), ('HEAD', 2), ('POST', 1), (None, 10)]:
                for _ in range(count):
                    self.record(method)
            self.record('POST', service='foreign')
        before = self.inv._db.total_changes
        with patch('socket.socket', side_effect=AssertionError('Unexpected network access')):
            result = execute(arguments(['rule-preview', 'portal', str(self.file)]), self.inv)
        self.assertEqual(result['totals'], dict(newly_denied=2, newly_allowed=1, unchanged=987, unevaluable=10))
        self.assertEqual(result['routes']['/preview'], result['totals'])
        self.assertEqual(result['samples'], 1000)
        self.assertTrue(result['retained_limit'])
        self.assertEqual((result['false_positives'], result['missed'], result['untested']), (1, 1, 0))
        self.assertFalse(result['deployable'])
        for case in result['fixtures'][:3]:
            self.assertTrue(case['proposed_allow'])
        self.assertEqual(before, self.inv._db.total_changes)
        self.assertEqual(self.inv.show('portal', policy=True)['revision'], 1)

    def test_reject_wrong_scope_unknown_actions_expiry_and_unbounded_inputs(self):
        for field in self.draft['binding']:
            wrong = dict(self.draft['binding'])
            wrong[field] = 'wrong'
            with self.assertRaises(Invalid):
                preview(self.inv, 'portal', json.dumps(dict(self.draft, binding=wrong)).encode())
        for changes in [dict(format='v2'), dict(route='*'), dict(route='/not-configured'),
                        dict(methods=[]), dict(methods=['GET', 'HEAD']), dict(methods=['GET']*2),
                        dict(methods=list(METHODS)), dict(action='enforce'), dict(unknown=True),
                        dict(expires='invalid'), dict(expires=True), dict(expires=stamp(utcnow())),
                        dict(expires=stamp(utcnow() + timedelta(days=8)))]:
            with self.assertRaises(Invalid, msg=changes):
                preview(self.inv, 'portal', json.dumps(dict(self.draft, **changes)).encode())
        for raw in [b'{}', self.raw[:-1] + b',"action":"monitor"}', b' '*8200, b'[]']:
            with self.assertRaises(Invalid):
                preview(self.inv, 'portal', raw)

    def test_old_incomplete_and_ineligible_records_stay_unknown(self):
        with self.inv._write():
            for change in (dict(route=None), dict(gaps=['inspection_budget']),
                           dict(inspection='skipped'), dict(ruleset='other'), dict(mode='other'),
                           dict(profile_revision=2), dict(policy_revision=3)):
                self.record('POST', **change)
            self.record('POST', route='/upload')
        report = preview(self.inv, 'portal', self.raw)
        self.assertEqual(report['totals'], dict(newly_denied=0, newly_allowed=0, unchanged=1, unevaluable=7))
        self.assertEqual(report['routes']['/upload']['unchanged'], 1)

    def test_viewer_and_replaced_policy_are_refused(self):
        reader = Login('atlas', 'reader', 'five words make a private passphrase', '')
        self.inv.add_viewer(reader)
        with open_inventory(self.state, reader) as inv:
            with self.assertRaisesRegex(Invalid, 'permissions'):
                preview(inv, 'portal', self.raw)
        self.inv.save_policy(self.policy, 1, 'Re-approved baseline')
        with self.assertRaises(Invalid):
            preview(self.inv, 'portal', self.raw)

    def test_withdrawal_invalidates_candidate(self):
        vendor = json.loads((EXAMPLES / 'atlas-osv.json').read_bytes())
        vendor.update(modified='2025-02-01T00:00:00Z', withdrawn='2025-02-01T00:00:00Z')
        self.file.write_text(json.dumps(vendor))
        refresh(self.inv, 'vendor', 'osv', 'Fictional', self.file)
        with self.assertRaises(Invalid):
            preview(self.inv, 'portal', self.raw)
