"""Exercise the local inventory with synthetic profiles and isolated state."""
import json
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from pr0tect.__main__ import demo, main
from lab_support import Account, save
from pr0tect.profile import FRESHNESS, MAX_BYTES, Invalid, load_profile, review
from pr0tect.report import render, save_report
from pr0tect.store import digest, open_inventory

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (ROOT / 'examples/atlas.json').read_bytes()
NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)


def encoded(**changes):
    return json.dumps(dict(json.loads(SAMPLE), **changes)).encode()


class ProfileTests(unittest.TestCase):
    def test_missing_fields_are_visible_and_monitor_is_implicit(self):
        record = load_profile(b'{"tenant":"atlas","service":"portal"}', 'atlas', NOW)
        self.assertEqual(record['mode'], 'monitor')
        gaps = review(record, NOW)
        self.assertEqual(gaps['bypass'], 'unknown')
        self.assertEqual(set(gaps['missing']), {
            'owner', 'hostname', 'upstream', 'product', 'version_source', 'reviewed_on',
            'listeners', 'observations'})

    def test_invalid_inputs_do_not_echo_payloads(self):
        samples = [
            b'{}', b'[]', b'\xff', b'a' * (MAX_BYTES + 1),
            b'{"tenant":"atlas","service":"a","service":"b"}',
            encoded(tenant=''), encoded(service='../portal'), encoded(mode='enforce'),
            encoded(owner='  '), encoded(product=123), encoded(reviewed_on='2026-02-31'),
            encoded(reviewed_on='2026-12-14'), encoded(hostname='bad/host'),
            encoded(private_key='HIDDEN'), encoded(owner='-----BEGIN HIDDEN-----'),
            encoded(version_source='unknown source'), encoded(observations=[None]),
            encoded(listeners={}), encoded(listeners=[{}] * 129),
        ]
        for data in samples:
            with self.subTest(prefix=data[:25]), self.assertRaises(Invalid) as error:
                load_profile(data, 'atlas', NOW)
            self.assertNotIn('HIDDEN', str(error.exception))

    def test_upstream_accepts_only_origins(self):
        for value in ('https://user:HIDDEN@host', 'ftp://host', 'https://host/secret',
                      'http://host?x=HIDDEN', 'http://host#HIDDEN', 'http://host:0',
                      'https://host:65536', 'https://[::1]extra', 'https://host\\name',
                      'https://h%20st', 'http://a..b', 'http://host:'):
            with self.subTest(value=value), self.assertRaises(Invalid):
                load_profile(encoded(upstream=value), 'atlas', NOW)
        for value in ('https://[2001:db8::1]:443', 'http://192.0.2.9', 'https://host.example'):
            profile = load_profile(encoded(upstream=value + '/'), 'atlas', NOW)
            self.assertEqual(profile['upstream'], value)

    def test_listener_evidence_and_bypass(self):
        record = load_profile(SAMPLE, 'atlas', NOW)
        public, private = record['listeners']
        self.assertEqual((public['scope'], private['scope']), ('public', 'private'))
        self.assertEqual(review(record, NOW)['bypass'], 'unknown')
        private.update(via='gateway')
        self.assertEqual(review(record, NOW)['bypass'], 'unknown')
        private.update(check='Route table')
        self.assertEqual(review(record, NOW), {'missing': [], 'bypass': 'none reported', 'issues': []})
        private.update(via='direct')
        self.assertEqual(review(record, NOW)['bypass'], 'direct')
        record['hostname'] = 'other.example'
        self.assertIn('hostname', review(record, NOW)['issues'][0])

    def test_duplicate_and_invalid_evidence(self):
        public = json.loads(SAMPLE)['listeners'][0]
        obs = json.loads(SAMPLE)['observations'][0]
        for listeners in ([public, dict(public, host=public['host'].upper())],
                          [dict(public, port=True)], [dict(public, via='verified')],
                          [dict(public, scope='other')], [dict(public, secret='abc')]):
            with self.subTest(listeners=listeners), self.assertRaises(Invalid):
                load_profile(encoded(listeners=listeners), 'atlas', NOW)
        for observations in ([obs, obs], [dict(obs, observed_at='2026-12-14T00:00:00Z')],
                             [dict(obs, observed_at='2026-12-11')], [dict(obs, source='')]):
            with self.subTest(observations=observations), self.assertRaises(Invalid):
                load_profile(encoded(observations=observations), 'atlas', NOW)

    def test_freshness_is_recomputed_and_evidence_is_grouped_by_instance(self):
        obs = json.loads(SAMPLE)['observations'][0]
        other = dict(obs, instance='web-02', build='demo-2')
        record = load_profile(encoded(observations=[obs, other]), 'atlas', NOW)
        boundary = NOW - timedelta(days=2) + FRESHNESS
        self.assertFalse(any('stale' in x or 'conflict' in x for x in review(record, boundary)['issues']))
        later = review(record, boundary + timedelta(seconds=1))
        self.assertEqual(sum('older than' in x for x in later['issues']), 2)
        conflict = dict(obs, source='config', build='demo-2')
        record = load_profile(encoded(observations=[obs, conflict]), 'atlas', NOW)
        self.assertTrue(any('conflicting' in x for x in review(record, NOW)['issues']))
        self.assertEqual(len(record['observations']), 2)
        record = load_profile(encoded(observations=[dict(conflict, product='Another')]), 'atlas', NOW)
        issues = review(record, NOW)['issues']
        self.assertTrue(any('conflicting' in x for x in issues))
        self.assertTrue(any('source' in x for x in issues))


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / 'one'
        self.path = self.state / 'inventory.sqlite3'
        self.account = Account(self.state)
        clock = patch('pr0tect.store.utcnow', return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)

    def test_history_and_reopen(self):
        with self.account.open() as inventory:
            first = save(inventory, SAMPLE, 0, 'Create')
            self.assertIsNone(first['previous'])
            self.assertEqual('operator', first['author'])
            self.assertEqual(first['saved_at'], '2026-12-13T12:00:00Z')
            with self.assertRaises(Invalid):
                save(inventory, SAMPLE, 1, '')
            second = save(inventory, encoded(owner='New owner'), 1, 'Transfer ownership')
            self.assertEqual(second['previous'], 1)
        with self.account.open() as inventory:
            self.assertEqual(inventory.show('portal'), second)
            self.assertEqual(inventory.show('portal', 1), first)
            self.assertEqual(inventory.snapshot()['services'], [second])
            history = inventory.history('portal')['history']
            self.assertEqual([row['reason'] for row in history], ['Transfer ownership', 'Create'])
            for revision in (0, 3, 2**64):
                with self.assertRaises(Invalid):
                    inventory.show('portal', revision)

    def test_overlapping_service_names_do_not_mix(self):
        other = self.root / 'two'
        other_account = Account(other, 'harbor')
        alternate = encoded(tenant='harbor', owner='Harbor operator')
        with self.account.open() as atlas, other_account.open() as harbor:
            save(atlas, SAMPLE, 0, 'Atlas only')
            self.assertEqual(harbor.snapshot()['services'], [])
            with self.assertRaises(Invalid):
                harbor.show('portal')
            with self.assertRaises(Invalid):
                harbor.history('portal')
            save(harbor, alternate, 0, 'Harbor only')
            for store, data in ((atlas, alternate), (harbor, SAMPLE), (atlas, b'{"service":"portal"}')):
                with self.assertRaises(Invalid):
                    save(store, data, 1, 'Wrong scope')
            self.assertNotIn('Harbor', render(atlas.snapshot()))
            self.assertNotIn('Atlas only', render(harbor.snapshot()))
            self.assertEqual(harbor.show('portal')['profile']['owner'], 'Harbor operator')
            self.assertEqual(atlas.show('portal')['revision'], 1)

    def test_concurrent_writers_cannot_overwrite_each_other(self):
        with self.account.open() as inventory:
            save(inventory, SAMPLE, 0, 'Initial')
        barrier = threading.Barrier(2, timeout=5)

        # Acquire separate authenticated connections before racing only the writes.
        lock = threading.Lock()

        def submit(name):
            with lock:
                cm = self.account.open()
                store = cm.__enter__()
            try:
                barrier.wait()
                try:
                    return save(store, encoded(owner=name), 1, name)['revision']
                except Invalid as error:
                    self.assertIn('Revision conflict', str(error))
                    return None
            finally:
                cm.__exit__(None, None, None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(submit, ('First', 'Second')), [2, None])
        with self.account.open() as inventory:
            self.assertEqual(len(inventory.history('portal')['history']), 2)

    def test_database_failure_cannot_split_history_from_profile(self):
        with self.account.open() as inventory:
            saved = save(inventory, SAMPLE, 0, 'First revision')
            inventory._db.execute("""CREATE TRIGGER simulate_failure AFTER INSERT ON revisions
                                     BEGIN SELECT RAISE(ABORT, 'failed'); END""")
            with self.assertRaises(sqlite3.Error):
                save(inventory, encoded(owner='Uncommitted'), 1, 'Attempt')
            self.assertEqual(inventory.show('portal'), saved)
            self.assertEqual(len(inventory.history('portal')['history']), 1)

    def test_private_state_and_no_reinitialization(self):
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            Account(self.state, 'harbor')
        alias = self.root / 'link'
        alias.symlink_to(self.state)
        with self.assertRaises(Invalid), open_inventory(alias, None):
            pass
        self.path.chmod(0o644)
        with self.assertRaises(Invalid), self.account.open():
            pass

    def test_report_escapes_input_and_never_overwrites(self):
        target = self.root / 'report.html'
        with self.account.open() as inventory:
            save(inventory, encoded(owner='<b>Owner & team</b>'), 0, '<script>demo</script>')
            snapshot = inventory.snapshot()
        save_report(target, snapshot)
        page = target.read_text(encoding='utf-8')
        self.assertIn('&lt;b&gt;Owner &amp; team&lt;/b&gt;', page)
        self.assertIn('&lt;script&gt;demo&lt;/script&gt;', page)
        self.assertNotIn('<script>', page)
        self.assertIn("default-src 'none'", page)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            save_report(target, snapshot)

    @patch('pr0tect.__main__.utcnow', new=lambda: NOW)
    def test_demo_without_network(self):
        with patch('socket.socket', side_effect=AssertionError('network access')):
            snapshot = demo()
            html = render(snapshot, demo=True)
        self.assertEqual(html.count('<details>'), 4)
        self.assertEqual(sum(bool(r['review']['issues']) for r in snapshot['services']), 3)
        self.assertIn('Fictional lab', html)
        self.assertNotIn('(uid ', html)
        self.assertNotIn('src=', html)
        self.assertNotIn('href=', html)

    def test_command_line_round_trip(self):
        def cli(*args, code=0):
            out, err = StringIO(), StringIO()
            with self.account.credentials() as login, patch(
                    'pr0tect.__main__.prompt', return_value=(login, None)), redirect_stdout(out), redirect_stderr(err):
                actual = main(['--state', str(self.state), '--as', 'atlas/operator', *map(str, args)])
            self.assertEqual(actual, code, err.getvalue())
            return json.loads(out.getvalue()) if not code else err.getvalue()

        source = self.root / 'profile.json'
        source.write_bytes(encoded(reviewed_on='2000-01-01', observations=[]))
        args = ('apply', source, '--approve-sha256', digest(source.read_bytes()), '--expect', '0', '--reason', 'Lab test')
        self.assertEqual(cli(*args)['revision'], 1)
        self.assertIn('Revision conflict', cli(*args, code=1))
        self.assertEqual(cli('list')['services'], [cli('show', 'portal')])
        self.assertEqual(cli('history', 'portal')['history'][0]['reason'], 'Lab test')
        target = self.root / 'inventory.html'
        cli('report', target)
        self.assertTrue(target.is_file())
        source.write_bytes(encoded(upstream='https://user:HIDDEN@host'))
        error = cli(*args, code=1)
        self.assertNotIn('Traceback', error)
        self.assertNotIn('HIDDEN', error)


class OfflineReportTests(unittest.TestCase):
    def test_standard_library_report_and_certificate_listing(self):
        # -S disables site-packages so this catches accidental optional dependencies.
        code = """
from pathlib import Path
import tempfile
from scripts.lab_support import Account, save
from pr0tect.__main__ import arguments, execute
with tempfile.TemporaryDirectory() as tmp:
    with Account(Path(tmp) / 'state').open() as inv:
        save(inv, Path('examples/atlas.json').read_bytes())
        assert execute(arguments(['certificate-list']), inv) == []
        page = Path(tmp) / 'report.html'
        execute(arguments(['report', str(page)]), inv)
        assert 'Certificate inventory' in page.read_text()
"""
        subprocess.run([sys.executable, '-S', '-c', code], check=True,
                       cwd=Path(__file__).resolve().parents[1])
