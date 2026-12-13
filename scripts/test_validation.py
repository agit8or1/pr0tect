import json
import sqlite3
import subprocess
import unittest
from copy import deepcopy
from datetime import timedelta
from unittest.mock import patch

from pilot_support import Pilot
from pr0tect.profile import Invalid
from pr0tect.publisher import Trust, delegate, public, publish
from pr0tect.store import utcnow
from pr0tect.validation import assessment, evaluate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Validation(Pilot, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.prepare()

    def test_manual_approval_and_publisher_boundaries(self):
        with patch('subprocess.run', side_effect=AssertionError('provider used')):
            bundle = self.bundle()
        self.assertEqual(self.report['roles'], [])
        self.assertEqual(self.report, assessment(self.inv, 'portal', self.report['id']))
        self.assertEqual(self.report['cost']['samples'], 1024)
        self.assertEqual(self.report['results']['untested'], 0)
        self.assertTrue(self.report['references'])
        self.assertEqual(self.report['results']['current'], ['GET', 'HEAD', 'POST'])
        altered = deepcopy(bundle)
        altered['data']['rule']['route'] = '/other'
        with self.assertRaises(Invalid):
            self.trust.validate(altered, 'atlas', 'portal', utcnow())
        for tenant, service, when in [('other', 'portal', utcnow()), ('atlas', 'other', utcnow()),
                                      ('atlas', 'portal', utcnow()+timedelta(hours=3))]:
            with self.assertRaises(Invalid):
                self.trust.validate(bundle, tenant, service, when)
        self.trust.validate(bundle, 'atlas', 'portal', utcnow(), accept=True)
        with self.assertRaises(Invalid):
            self.trust.validate(bundle, 'atlas', 'portal', utcnow(), accept=True)
        for key, digest in [(self.publisher, 'a'*64), (self.root, self.report['digest'])]:
            with self.assertRaises(Invalid):
                publish(self.inv, 'portal', self.report['id'], digest, key, self.trust, 2)

    def test_revoke_rotate_offline_and_restore(self):
        old = self.bundle()
        key = public(self.publisher)
        self.publisher = Ed25519PrivateKey.generate()
        for packet in [delegate(self.root, 2, public(self.publisher), []),
                       delegate(self.publisher, 2, public(self.publisher), [key])]:
            with self.assertRaises(Invalid):
                self.trust.recover(packet)
        self.trust.recover(delegate(self.root, 2, public(self.publisher), [key]))
        db = sqlite3.connect(self.home / 'ledger')
        self.addCleanup(db.close)
        restored = Trust(db, public(self.root))
        for stale in [self.first, delegate(self.root, 3, key, [public(self.publisher)])]:
            with self.assertRaises(Invalid):
                restored.recover(stale)
        with self.assertRaises(Invalid):
            restored.validate(old, 'atlas', 'portal', utcnow())
        restored.validate(self.bundle(2), 'atlas', 'portal', utcnow(), accept=True)

    def test_optional_classifiers_only_receive_bits(self):
        with patch('subprocess.run', wraps=subprocess.run) as worker:
            self.bundle(models=True)
        self.assertEqual(len(self.report['roles']), 5)
        self.assertEqual(len({r['model'] for r in self.report['roles']}), 5)
        self.assertEqual(json.loads(worker.call_args.kwargs['input']), [1, 0, 1, 0, 0, 0, 0, 0])
        self.assertEqual(worker.call_args.kwargs['env'], {})
        self.assertNotIn('UNTRUSTED', json.dumps(self.report))
        bad = json.dumps(dict(self.rule, methods=['GET'])).encode()
        case = evaluate(self.inv, 'portal', bad, models=True)
        self.assertIn('Objection from compatibility', case['objections'])
        self.assertEqual(case['results']['false_positives'], 1)
        with patch('subprocess.run', side_effect=OSError):
            self.assertIn('Missing isolated reviews',
                          evaluate(self.inv, 'portal', self.raw, models=True)['objections'])

    def test_quarantine_and_model_votes_cannot_override(self):
        with patch('pr0tect.validation.MAX_NS', 0):
            with self.assertRaises(Invalid):
                self.bundle()
        self.assertEqual(self.report['status'], 'quarantined')
        with patch('pr0tect.validation.MAX_ALLOC', 0):
            with self.assertRaises(Invalid):
                self.bundle()
        with patch('pr0tect.validation._roles', return_value=[
                dict(role=r, finding=f, model=r) for r, f in zip(
                    ['research', 'draft', 'review', 'compatibility', 'incident'],
                    ['evidence', 'restrict', 'support', 'support', 'investigate'])]):
            for methods in [['HEAD'], ['GET', 'HEAD', 'DELETE']]:
                case = evaluate(self.inv, 'portal', json.dumps(dict(self.rule, methods=methods)).encode(),
                                models=True)
                self.assertEqual(case['status'], 'quarantined')
                with self.assertRaises(Invalid):
                    publish(self.inv, 'portal', case['id'], case['digest'], self.publisher, self.trust, 1)
            with self.assertRaises(Invalid):
                evaluate(self.inv, 'portal', json.dumps(dict(self.rule, route='/*')).encode(), models=True)
