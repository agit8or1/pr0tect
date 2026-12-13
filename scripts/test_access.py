"""Exercise the operator, policy and review boundaries against two real databases."""
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from lab_support import Account, save
from pr0tect.access import Login, totp
from pr0tect.profile import Invalid
from pr0tect.store import BASE, digest, open_inventory

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (ROOT / 'examples/atlas.json').read_bytes()
POLICY = (ROOT / 'examples/portal-policy.json').read_bytes()


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / 'one'
        self.account = Account(self.state)
        self.viewer = Login('atlas', 'second', 'a synthetic passphrase for testing')

    def test_mfa_requires_both_factors_and_rejects_replay_and_missing_scope(self):
        # RFC 6238 SHA-1 vector at second 59, truncated to six digits.
        self.assertEqual(totp(b'12345678901234567890', 1), '287082')
        with self.account.credentials() as login:
            for bad in (None, replace(login, tenant=''), replace(login, tenant='other'),
                        replace(login, password='incorrect'), replace(login, code='')):
                with self.assertRaises(Invalid), open_inventory(self.state, bad):
                    pass
            with open_inventory(self.state, login) as inventory:
                self.assertEqual(inventory.user, 'operator')
            with self.assertRaises(Invalid), open_inventory(self.state, login):
                pass
            self.assertNotIn(login.password, repr(login))

    def test_persistent_throttle(self):
        with self.account.credentials() as login:
            for _ in range(5):
                with self.assertRaises(Invalid), open_inventory(self.state, replace(login, code='')):
                    pass
            with self.assertRaises(Invalid), open_inventory(self.state, login):
                pass
        self.account.step += 2
        with self.account.open() as inventory:
            self.assertEqual(inventory.user, 'operator')

    def test_viewer_can_reproduce_but_cannot_change_promote_or_retain_access(self):
        with self.account.open() as admin:
            profile = save(admin, SAMPLE)
            policy = admin.save_policy(POLICY, 0, 'First routes')
            admin.add_viewer(self.viewer)
            with open_inventory(self.state, self.viewer) as viewer:
                self.assertEqual(viewer.show('portal'), profile)
                self.assertEqual(viewer.show('portal')['profile']['owner'], 'Web operations')
                self.assertEqual(viewer.show('portal', policy=True), policy)
                for attempt in (lambda: save(viewer, SAMPLE, 1),
                                lambda: viewer.save_policy(POLICY, 1, 'Edit'),
                                lambda: viewer.save_policy(POLICY.replace(b'monitor', b'enforce'), 1, 'Promote'),
                                lambda: viewer.queue_review('portal'),
                                lambda: viewer.add_viewer(self.viewer)):
                    with self.assertRaisesRegex(Invalid, 'permissions'):
                        attempt()
                admin.disable('second')
                with self.assertRaises(Invalid):
                    viewer.snapshot()
        with self.assertRaises(Invalid), open_inventory(self.state, self.viewer):
            pass

    def test_policy_history_and_approval(self):
        with self.account.open() as admin:
            proposed = admin.inspect(SAMPLE)
            with self.assertRaises(Invalid):
                admin.apply(SAMPLE + b' ', 0, 'Altered', approved=proposed['sha256'])
            self.assertEqual(admin.snapshot()['services'], [])
            save(admin, SAMPLE)
            first = admin.save_policy(POLICY, 0, 'Initial')
            second = admin.save_policy(POLICY.replace(b'8192', b'1024'), 1, 'Lower size')
            self.assertEqual(first, admin.show('portal', 1, policy=True))
            self.assertEqual(second['previous'], 1)
            self.assertEqual(second['author'], 'operator')
            for bad, rev, reason in [(POLICY, 1, 'stale'), (POLICY, 2, ''),
                                     (POLICY.replace(b'atlas', b'harbor'), 2, 'other'),
                                     (POLICY.replace(b'monitor', b'enforce'), 2, 'block'),
                                     (POLICY.replace(b'preview', b'publish'), 2, 'duplicate')]:
                with self.assertRaises(Invalid):
                    admin.save_policy(bad, rev, reason)
            self.assertEqual([r['reason'] for r in admin.history('portal', policy=True)['history']],
                             ['Lower size', 'Initial'])

    def test_tenant_scoped_jobs_cache_signatures_events_and_exports(self):
        other = Account(self.root / 'two', 'harbor')
        with self.account.open() as a, other.open() as b:
            save(a, SAMPLE)
            save(b, SAMPLE.replace(b'"atlas"', b'"harbor"'))
            a.add_viewer(self.viewer)
            with self.assertRaises(Invalid), open_inventory(other.path, self.viewer):
                pass
            # Deliberately collide service and job IDs in both tenants.
            with patch('pr0tect.store.secrets.token_hex', return_value='abc'):
                job = a.queue_review('portal')['job']
                b.queue_review('portal')
            signed = a.run_review('portal', job)
            self.assertFalse(b.events('portal')['events'][0]['kind'] == 'review_complete')
            with self.assertRaises(Invalid):
                b.review_result('portal', job)
            with self.assertRaises(Invalid):
                a.run_review('portal', job)
            with self.assertRaises(Invalid):
                a.review_result('different', job)
            for bad_scope in ('', None):
                with self.assertRaises(Invalid):
                    b.run_review(bad_scope, job)
            b.run_review('portal', job)
            with b._db:
                b._db.execute('UPDATE review_cache SET result=?,signature=?',
                              (json.dumps(signed['result'], sort_keys=True), signed['signature']))
            with self.assertRaises(Invalid):
                b.review_result('portal', job)
            self.assertNotIn('harbor', json.dumps(a.snapshot()))
            self.assertEqual(a.review_result('portal', job), signed)
            stale = a.queue_review('portal')['job']
            save(a, SAMPLE, 1)
            with self.assertRaises(Invalid):
                a.run_review('portal', stale)

    def test_upgrade_keeps_legacy_snapshot_unapproved(self):
        old = self.root / 'old'
        old.mkdir(mode=0o700)
        path = old / 'inventory.sqlite3'
        path.touch(mode=0o600)
        db = sqlite3.connect(path)
        db.executescript(BASE + 'PRAGMA user_version=1;')
        db.execute('INSERT INTO workspace VALUES (1,"atlas")')
        db.execute('INSERT INTO revisions VALUES ("atlas","portal",1,"then","local","legacy",?)',
                   (SAMPLE.decode(),))
        db.commit()
        db.close()
        with self.assertRaises(Invalid):
            Account(old, 'other', upgrade=True)
        migrated = Account(old, upgrade=True)
        with migrated.open() as inventory:
            self.assertIsNone(inventory.show('portal')['approved_sha256'])
            self.assertEqual(save(inventory, SAMPLE, 1)['approved_sha256'], digest(SAMPLE))
        with self.assertRaises(Invalid):
            Account(old, upgrade=True)
