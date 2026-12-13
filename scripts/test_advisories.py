"""Offline advisory tests. Every source is fictional and restricted to temporary storage."""
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from lab_support import Account, save
from pr0tect import advisories as feeds
from pr0tect.__main__ import arguments, execute
from pr0tect.access import Login
from pr0tect.exposure import review
from pr0tect.profile import Invalid
from pr0tect.store import open_inventory, stamp, utcnow

EXAMPLES = Path(__file__).resolve().parents[1] / 'examples'
OSV, KEV = EXAMPLES / 'atlas-osv.json', EXAMPLES / 'atlas-kev.json'
CVE = 'CVE-2099-0001'


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.state = self.folder / 'state'
        connection = Account(self.state).open()
        self.admin = connection.__enter__()
        self.addCleanup(connection.__exit__, None, None, None)
        self.file = self.folder / 'snapshot'
        self.profile = json.loads((EXAMPLES / 'atlas.json').read_bytes())
        self.profile['observations'][0].update(ecosystem='Go', package='example.org/atlas/portal',
                                               observed_at=stamp(utcnow()))
        save(self.admin, json.dumps(self.profile).encode())

    def import_both(self):
        for source, kind, file in (('catalog', 'kev', KEV), ('vendor', 'osv', OSV)):
            args = arguments(['advisory-import', source, kind, str(file), '--terms', 'Fictional data'])
            self.assertEqual(execute(args, self.admin)['status'], 'updated')

    def record(self, service='portal', **changes):
        meta = dict(profile_revision=1, route='/preview', method='GET', status=200,
                    inspection='metadata_only', lost_events=0, gaps=[])
        with self.admin._write():
            self.admin._event(service, 'request', dict(meta, **changes))

    def test_cli_identity_content_digest_and_scoping(self):
        self.assertEqual(feeds.catalog(self.admin)['feeds'], [])
        self.import_both()
        data = execute(arguments(['advisory-list']), self.admin)
        self.assertEqual(len(data['advisories']), 1)
        self.assertTrue(data['advisories'][0]['listed'])
        self.assertEqual(data['advisories'][0]['sources'], ['catalog', 'vendor'])
        self.assertEqual(len(data['feeds'][0]['sha256']), 64)
        self.assertEqual(data['feeds'][0]['terms'], 'Fictional data')
        self.assertEqual(feeds.refresh(self.admin, 'vendor', 'osv', 'Fictional data', OSV)['status'], 'unchanged')
        self.assertEqual(len(feeds.history(self.admin, 'vendor')), 1)
        with self.assertRaises(Invalid):
            feeds.refresh(self.admin, 'vendor', 'kev', 'Fictional data', KEV)
        with Account(self.folder / 'other', tenant='elsewhere').open() as other:
            self.assertEqual(feeds.catalog(other)['advisories'], [])
        viewer = Login('atlas', 'reader', 'five words make a private passphrase', '')
        self.admin.add_viewer(viewer)
        with open_inventory(self.state, viewer) as reader:
            self.assertEqual(len(feeds.catalog(reader)['feeds']), 2)
            with self.assertRaisesRegex(Invalid, 'permissions'):
                feeds.refresh(reader, 'vendor', 'osv', 'Fictional data', OSV)

    def test_failed_reads_duplicates_rollback_and_recovery(self):
        self.import_both()
        previous = feeds.history(self.admin, 'catalog', 1)
        doc = json.loads(KEV.read_bytes())
        for raw in (b'{"count":0,"count":2}', b'[]', b'{"dateReleased":NaN}',
                    json.dumps(dict(doc, count=3)).encode(),
                    json.dumps(dict(doc, catalogVersion='edited')).encode(),
                    json.dumps(dict(doc, dateReleased='2025-01-01T00:00:00Z')).encode(),
                    json.dumps(dict(doc, dateReleased='2999-01-01T00:00:00Z')).encode()):
            self.file.write_bytes(raw)
            with self.assertRaises(Invalid):
                feeds.refresh(self.admin, 'catalog', 'kev', 'test', self.file)
        self.file.unlink()
        self.file.symlink_to(KEV)
        with self.assertRaises(Invalid):
            feeds.refresh(self.admin, 'catalog', 'kev', 'test', self.file)
        with patch('pr0tect.advisories.utcnow', return_value=utcnow() + timedelta(hours=3)):
            status = feeds.catalog(self.admin)['feeds'][0]
        self.assertEqual(status['status'], 'failed')
        self.assertGreaterEqual(status['received_age_seconds'], 10800)
        self.assertEqual(feeds.history(self.admin, 'catalog', 1), previous)
        self.assertEqual(len(feeds.catalog(self.admin)['advisories']), 1)
        self.assertEqual(feeds.refresh(self.admin, 'catalog', 'kev', 'Fictional data', KEV)['status'], 'unchanged')

    def test_scheduled_retry_and_revoked_operator(self):
        log = []
        def wait(seconds):
            self.assertEqual(seconds, 3600)
            if len(log) == 1:
                self.file.write_bytes(OSV.read_bytes())
            else:
                with self.admin._db:
                    self.admin._db.execute('UPDATE operators SET enabled=0')
        with patch('pr0tect.advisories.time.sleep', side_effect=wait):
            with self.assertRaisesRegex(Invalid, 'permissions'):
                feeds.watch(self.admin, 'vendor', 'osv', 'synthetic', self.file, emit=log.append)
        self.assertEqual([json.loads(x)['status'] for x in log], ['failed', 'updated'])

    def test_aliases_conflicts_explicit_withdrawal_and_history(self):
        self.import_both()
        record = json.loads(OSV.read_bytes())
        other = dict(record, id='LAB-2', aliases=['LAB-2099-1', 'REF-3'])
        other['affected'][0]['versions'] = ['different-build']
        self.file.write_text(json.dumps(other))
        feeds.refresh(self.admin, 'second', 'osv', 'test', self.file)
        item = review(self.admin, 'portal', 'REF-3')
        self.assertTrue(item['conflict'])
        self.assertEqual(item['version'], 'unknown')
        self.assertEqual(item['id'], CVE)
        self.assertEqual(len(feeds.catalog(self.admin)['advisories']), 1)
        del other['aliases']
        other.update(modified='2025-01-02T00:00:00Z', withdrawn='2025-01-02T00:00:00Z')
        self.file.write_text(json.dumps(other))
        feeds.refresh(self.admin, 'second', 'osv', 'test', self.file)
        self.assertEqual(feeds.catalog(self.admin)['advisories'][0]['withdrawals'], ['LAB-2'])
        self.assertIsNone(feeds.history(self.admin, 'second', 1)['records']['LAB-2']['withdrawn'])
        with self.assertRaises(Invalid):
            feeds.refresh(self.admin, 'second', 'osv', 'test', OSV)

    def test_earlier_boundaries_gaps_and_different_current_version(self):
        self.record('unrelated')
        self.record(route='/first')
        self.record(route='/second')
        self.record(route=None)
        self.record(profile_revision=9)
        self.record(gaps=['encoded_body'], lost_events=4)
        self.profile['observations'][0]['build'] = 'later'
        save(self.admin, json.dumps(self.profile).encode(), 1)
        self.record(profile_revision=2)
        self.import_both()
        self.record(route='/after-import')
        item = execute(arguments(['advisory-review', 'portal', CVE]), self.admin)
        self.assertEqual((item['reviewed'], item['leads']), (6, 2))
        self.assertEqual((item['version'], item['mitigation']), ('unknown', 'unverified'))
        self.assertEqual(item['earliest']['route'], '/first')
        self.assertEqual(item['earliest']['profile_revision'], 1)
        self.assertEqual(item['gaps']['Lost events'], 4)
        self.assertEqual(item['gaps']['Missing request metadata'], 1)
        self.assertEqual(item['gaps']['Missing approved inventory for this time'], 1)
        self.assertEqual(item['gaps']['Unverified or alternate listener paths'], 1)
        self.assertIn('unconfirmed', item['conclusion'])
        self.assertNotIn('/after-import', json.dumps(item))

    def test_unknown_range_staleness_and_no_inference_from_kev(self):
        self.record()
        feeds.refresh(self.admin, 'catalog', 'kev', 'test', KEV)
        self.assertEqual(review(self.admin, 'portal', CVE)['version'], 'unknown')
        raw = json.loads(OSV.read_bytes())
        pkg = raw['affected'][0]
        del pkg['versions']
        pkg['ranges'] = [dict(type='SEMVER', events=[dict(introduced='0'), dict(fixed='2.0.0')])]
        self.file.write_text(json.dumps(raw))
        feeds.refresh(self.admin, 'range', 'osv', 'test', self.file)
        self.assertEqual(review(self.admin, 'portal', CVE)['leads'], 0)
        raw.update(modified='2025-01-02T00:00:00Z')
        pkg['versions'] = ['demo-1']
        self.file.write_text(json.dumps(raw))
        feeds.refresh(self.admin, 'range', 'osv', 'test', self.file)
        self.assertEqual(review(self.admin, 'portal', CVE)['version'], 'listed build')
        with patch('pr0tect.exposure.utcnow', return_value=utcnow() + timedelta(days=8)):
            item = review(self.admin, 'portal', CVE)
        self.assertEqual(item['version'], 'unknown')
        self.assertEqual(item['leads'], 1)
