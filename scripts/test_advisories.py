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

    def test_window_uses_inventory_at_request_time_and_reports_gaps(self):
        # Give the events distinct timestamps inside the same pre-import window.
        base = utcnow().replace(microsecond=0) - timedelta(hours=2)
        self.profile['observations'][0]['observed_at'] = stamp(base)
        with patch('pr0tect.store.utcnow', return_value=base):
            save(self.admin, json.dumps(self.profile).encode(), 1)
        def at(minutes):
            return stamp(base + timedelta(minutes=minutes))
        for n in range(1, 6):
            with patch('pr0tect.store.utcnow', return_value=base + timedelta(minutes=n)):
                self.record(profile_revision=2, route=f'/route{n}')
        execute(arguments(['advisory-gap', 'portal', '--start', at(2), '--end', at(3),
                           '--reason', 'offline']), self.admin)
        self.import_both()
        self.record(lost_events=6)
        result = review(self.admin, 'portal', CVE, start=at(2), end=at(5))
        self.assertEqual(result['reviewed'], 3)
        self.assertEqual(result['earliest']['route'], '/route2')
        self.assertEqual(result['latest']['route'], '/route4')
        self.assertEqual(result['window']['retained_start'], at(1))
        self.assertEqual(result['window']['intervals'][0]['reason'], 'offline')
        self.assertNotIn('Lost events', result['gaps'])
        absent = review(self.admin, 'portal', CVE, start=at(3), end=at(5), required=['body'])
        self.assertEqual(absent['window']['intervals'], [])
        self.assertEqual(absent['window']['unavailable'], ['body'])
        self.assertEqual((absent['leads'], absent['unknown']), (0, 2))
        for start, end in [(at(2), None), (at(3), at(2)), (at(3), at(200)), (None, at(2))]:
            with self.assertRaises(Invalid):
                review(self.admin, 'portal', CVE, start=start, end=end)

    def test_save_retry_withdrawal_and_tamper_detection(self):
        from pr0tect.reviews import saved
        self.record()
        self.import_both()
        capture = arguments(['advisory-review', 'portal', CVE, '--save'])
        first = execute(capture, self.admin)
        self.assertEqual(first['leads'], 1)
        self.assertEqual(first, review(self.admin, 'portal', 'LAB-2099-1', save=True))
        self.assertEqual(len(saved(self.admin, 'portal')), 1)
        withdrawn = json.loads(OSV.read_bytes())
        withdrawn.update(modified='2025-02-01T00:00:00Z', withdrawn='2025-02-01T00:00:00Z')
        self.file.write_text(json.dumps(withdrawn))
        feeds.refresh(self.admin, 'vendor', 'osv', 'test', self.file)
        changed = execute(capture, self.admin)
        self.assertEqual(changed['withdrawals'], ['LAB-2099-1'])
        self.assertNotEqual(changed['review_id'], first['review_id'])
        self.assertEqual(changed['leads'], 0)
        self.assertEqual(len(execute(arguments(['advisory-reviews', 'portal']), self.admin)), 2)
        self.assertEqual(saved(self.admin, 'portal', first['review_id']), first)
        with self.admin._db:
            self.admin._db.execute("UPDATE advisory_reviews SET payload='{}'")
        with self.assertRaisesRegex(Invalid, 'authentication'):
            saved(self.admin, 'portal', first['review_id'])

    def test_saved_review_identity_permission_and_monitor_scope(self):
        from pr0tect.reviews import saved
        self.import_both()
        self.admin.save_policy((EXAMPLES / 'portal-policy.json').read_bytes(), 0, 'Portal')
        result = review(self.admin, 'portal', CVE, save=True)
        self.assertEqual(result['coverage']['status'], 'unverified')
        self.assertEqual(result['coverage']['total'], 2)
        self.assertEqual(result['coverage']['binding']['policy_revision'], 1)
        self.assertEqual(result['decisions']['version']['status'], 'affected')
        self.assertTrue(all(v['at'] and v['reason'] for v in result['decisions'].values()))
        save(self.admin, json.dumps(dict(self.profile, service='other')).encode())
        with self.assertRaises(Invalid):
            saved(self.admin, 'other', result['review_id'])
        viewer = Login('atlas', 'reader', 'five words make a private passphrase', '')
        self.admin.add_viewer(viewer)
        with open_inventory(self.state, viewer) as reader:
            self.assertEqual(saved(reader, 'portal', result['review_id']), result)
            with self.assertRaisesRegex(Invalid, 'permissions'):
                review(reader, 'portal', CVE, save=True)

    def test_likelihood_refresh_cannot_create_later_leads(self):
        self.record()
        self.import_both()
        self.record()
        data = dict(status='OK', total=1, data=[dict(cve=CVE, epss='0.438', date=stamp(utcnow())[:10])])
        self.file.write_text(json.dumps(data))
        args = arguments(['advisory-import', 'scores', 'epss', str(self.file), '--terms', 'sample'])
        execute(args, self.admin)
        result = review(self.admin, 'portal', CVE)
        self.assertEqual(result['leads'], 1)
        self.assertEqual(result['likelihood'], '43.80% · 30 days')

    def test_saved_html_export_is_disconnected_private_and_no_clobber(self):
        self.record(route='<script>hidden()</script>')
        self.import_both()
        item = review(self.admin, 'portal', CVE, save=True)
        html = self.folder / 'snapshot.html'
        args = arguments(['advisory-reviews', 'portal', '--id', item['review_id'], '--output', str(html)])
        self.assertEqual(execute(args, self.admin)['review_id'], item['review_id'])
        self.assertEqual(html.stat().st_mode & 0o777, 0o600)
        page = html.read_text()
        self.assertIn("default-src 'none'", page)
        self.assertIn('&lt;script&gt;', page)
        self.assertNotIn('<script', page)
        self.assertNotIn('PRIVATE KEY', page)
        self.assertIn('Listener coverage', page)
        with self.assertRaises(FileExistsError):
            execute(args, self.admin)
