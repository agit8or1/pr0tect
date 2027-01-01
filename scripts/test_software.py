"""Exercise update review and atomic switch without external network access."""
import io
import os
import sys
from types import SimpleNamespace
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from pr0tect import software as sw


class Updates(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.root / 'initial'
        self.revision = 'b' * 40
        for name, rev in [('initial', 'a' * 40), ('candidate', self.revision)]:
            folder = self.root / name
            app = folder / 'app'
            (app / 'pr0tect').mkdir(parents=True)
            (app / 'pr0tect/__main__.py').write_text('# ' + rev)
            (app / 'pr0tect/software.py').write_text('# update')
            (app / 'requirements.txt').write_text('same')
            (folder / 'env').mkdir()
            (folder / 'run').write_text('unchanged')
            self.doc = dict(project=sw.PROJECT, schema='pr0tect-reviewed-build-v1',
                            revision=rev, package_sha256=sw.table(app))
            (folder / 'build.json').write_text(json.dumps(self.doc))
        self.link = self.root / 'start'
        self.link.symlink_to(self.base / 'run')
        self.up = sw.Software(self.base)
        self.app = self.root / 'candidate/app'
        self.enterContext(patch.object(sw, 'download', side_effect=self.fetch))
        self.run_test = self.enterContext(patch.object(subprocess, 'run'))
        self.enterContext(patch('builtins.print'))

    def fetch(self, url, limit):
        if url == sw.HEAD:
            return json.dumps(dict(ref='refs/heads/' + sw.BRANCH, object=dict(sha='c'*40))).encode()
        if url.startswith(sw.API + '/compare/'):
            return json.dumps(dict(status=getattr(self,'status','ahead'), merge_base_commit=dict(sha='a'*40))).encode()
        if url == sw.MANIFEST.format('c'*40):
            return json.dumps(self.doc).encode()
        self.assertEqual(url, sw.ARCHIVE + self.revision)
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, 'w') as archive:
            for file in self.app.rglob('*'):
                if file.is_file():
                    archive.write(file, f'pr0tect-{self.revision}/' + file.relative_to(self.app).as_posix())
        return blob.getvalue()

    def review(self):
        result = self.up.check('check')
        code = self.up.review[2]
        self.assertNotIn(code, json.dumps(result))
        return code.encode()

    def test_saved_indicator_pack_cannot_be_silently_downgraded(self):
        with self.assertRaisesRegex(ValueError, 'does not declare the saved basic indicator pack'):
            self.up.select('install', self.review(), requires_screen=True)
        self.assertEqual(self.link.resolve(), self.base / 'run')
        (self.app / 'pr0tect/releases.json').write_text(json.dumps({'capabilities': ['web-basic-v1']}))
        self.doc['package_sha256'] = sw.table(self.app)
        self.up.select('install', self.review(), requires_screen=True)
        selected = self.link.resolve()
        upgraded = sw.Software(selected.parent)
        upgraded.check('previous')
        with self.assertRaisesRegex(ValueError, 'does not declare the saved basic indicator pack'):
            upgraded.select('rollback', upgraded.review[2].encode(), requires_screen=True)
        self.assertEqual(self.link.resolve(), selected)

    def test_paused_service_downgrade_refused(self):
        (self.app / 'pr0tect/releases.json').write_text(json.dumps({'capabilities': ['web-basic-v1']}))
        self.doc['package_sha256'] = sw.table(self.app)
        with self.assertRaisesRegex(ValueError, 'cannot preserve paused services'):
            self.up.select('install', self.review(), requires_screen=True, requires_pause=True)
        self.assertEqual(self.link.resolve(), self.base / 'run')
        (self.app / 'pr0tect/releases.json').write_text(json.dumps({'capabilities': ['web-basic-v1', 'web-pause-v1']}))
        self.doc['package_sha256'] = sw.table(self.app)
        self.up.select('install', self.review(), requires_screen=True, requires_pause=True)
        selected = self.link.resolve()
        upgraded = sw.Software(selected.parent)
        upgraded.check('previous')
        with self.assertRaisesRegex(ValueError, 'cannot preserve paused services'):
            upgraded.select('rollback', upgraded.review[2].encode(), requires_pause=True)
        self.assertEqual(self.link.resolve(), selected)

    def test_custom_health_path_downgrade_refused(self):
        (self.app / 'pr0tect/releases.json').write_text(json.dumps({'capabilities': ['web-basic-v1', 'web-pause-v1']}))
        self.doc['package_sha256'] = sw.table(self.app)
        with self.assertRaisesRegex(ValueError, 'cannot preserve custom destination health paths'):
            self.up.select('install', self.review(), requires_probe_path=True)
        self.assertEqual(self.link.resolve(), self.base / 'run')
        (self.app / 'pr0tect/releases.json').write_text(json.dumps({'capabilities': [
            'web-basic-v1', 'web-pause-v1', 'web-probe-path-v1']}))
        self.doc['package_sha256'] = sw.table(self.app)
        self.up.select('install', self.review(), requires_probe_path=True)
        selected = self.link.resolve()
        upgraded = sw.Software(selected.parent)
        upgraded.check('previous')
        with self.assertRaisesRegex(ValueError, 'cannot preserve custom destination health paths'):
            upgraded.select('rollback', upgraded.review[2].encode(), requires_probe_path=True)
        self.assertEqual(self.link.resolve(), selected)

    def test_persistent_build_history_matches_actual_start(self):
        self.up.record_start()
        self.up.record_start()
        code = self.review()
        self.up.select('install', code)
        new = sw.Software(self.link.resolve().parent)
        new.record_start()
        result = new.status()['history']
        self.assertEqual([r['action'] for r in result], ['updated', 'install', 'started'])
        self.assertNotIn(code.decode(), json.dumps(result))
        self.assertEqual(result[0]['revision'], self.revision)
        new.check('previous')
        new.select('rollback', new.review[2].encode())
        old = sw.Software(self.link.resolve().parent)
        old.record_start()
        self.assertEqual([r['action'] for r in old.status()['history'][:2]], ['reverted', 'rollback'])
        self.assertEqual(old.status()['history'][0]['revision'], self.up.current['revision'])

    def test_failed_start_is_not_reported_as_success(self):
        self.up.record_start()
        self.up.record('install', self.doc, None)
        restarted = sw.Software(self.base)
        restarted.record_start()
        self.assertEqual(restarted.status()['history'][0]['action'], 'different')
        self.assertFalse(restarted.status()['history_error'])

    def test_history_storage_error_does_not_prevent_start(self):
        (self.root / 'build-history.sqlite').mkdir()
        self.up.record_start()
        self.assertTrue(self.up.status()['history_error'])
        self.assertEqual(self.up.status()['history'], [])

    def test_next_launch_and_missing_previous_are_safe_to_display(self):
        import asyncio
        original = self.up.status()
        self.assertEqual(original['next_launch']['state'], 'running')
        self.assertEqual(original['next_launch']['revision'], original['current'])
        staged = self.up.select('install', self.review())
        pending = staged['software']
        self.assertEqual(pending['current'], 'a'*40)
        self.assertEqual(pending['next_launch']['revision'], self.revision)
        self.assertEqual(pending['next_launch']['state'], 'staged')
        self.assertEqual(asyncio.run(self.up.request('check', b''))['software'], pending)
        new = sw.Software(self.link.resolve().parent)
        self.assertEqual(new.status()['next_launch']['state'], 'running')
        for contents in (None, b'{', b'[]', b'{}'):
            record = self.base / 'build.json'
            if record.exists():
                record.unlink()
            if contents is not None:
                record.write_bytes(contents)
            report = new.status()
            self.assertEqual(report['next_launch']['state'], 'running')
            self.assertIsNone(report['rollback'])
            self.assertTrue(report['previous_unavailable'])
            error = asyncio.run(new.request('previous', b''))
            self.assertIn('rollback build is unavailable', error['message'])
            self.assertNotIn(str(self.root), json.dumps(error))
        self.assertEqual(self.link.resolve(), new.release / 'run')

    def test_missing_or_unsafe_launcher_never_prompts_restart_or_updates(self):
        import asyncio
        for target in (None, self.root / 'missing/run', self.root / 'start',
                       self.root / 'candidate/build.json', self.root.parent / 'unrelated/run'):
            self.link.unlink(missing_ok=True)
            if target is not None:
                self.link.symlink_to(target)
            report = self.up.status()
            self.assertEqual(report['next_launch'], {'state':'unavailable'})
            self.assertFalse(report['restart'])
            error = asyncio.run(self.up.request('check', b''))
            self.assertEqual(error['state'], 'error')
            self.assertIn('Keep the current service running', error['message'])
            self.assertNotIn(str(self.root), json.dumps(error))
        sw.download.assert_not_called()
        self.run_test.assert_not_called()

    def test_install_restart_and_rollback(self):
        self.up.select('install', self.review())
        self.assertTrue(self.up.status()['restart'])
        new = sw.Software(self.link.resolve().parent)
        self.assertEqual(new.check('check')['state'], 'current')
        self.assertEqual(new.check('previous')['operation'], 'rollback')
        new.select('rollback', new.review[2].encode())
        self.assertEqual(self.link.resolve(), self.base / 'run')
        self.assertEqual(self.run_test.call_count, 2)

    def test_systemd_selects_trial_only_for_capable_candidate(self):
        module = self.app / 'pr0tect'
        (module / 'ui').mkdir()
        for name in ('operators.py', 'management.py', 'service_state.py', 'ui/login.html'):
            (module / name).write_text('fixture')
        with patch.dict(os.environ, PR0TECT_SYSTEMD='1'):
            self.doc['package_sha256'] = sw.table(self.app)
            with self.assertRaises(sw.Invalid):
                self.up.select('install', self.review())
            self.assertEqual(self.link.resolve(), self.base / 'run')
            (module / 'software.py').write_text('def accept_trial(): pass')
            self.doc['package_sha256'] = sw.table(self.app)
            self.up.select('install', self.review())
            self.assertEqual(self.link.resolve().name, 'trial')
            self.assertTrue(self.up.status()['restart'])
            self.assertEqual(self.up.status()['next_launch']['launcher'], 'trial')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'The service launcher requires Linux.')
    def test_managed_rollback_uses_trial_without_mutating_previous_build(self):
        # Build a disposable prior package that supports startup acceptance.
        app = self.base / 'app'
        module = app / 'pr0tect'
        (module / 'ui').mkdir()
        for name in ('operators.py', 'management.py', 'service_state.py', 'ui/login.html'):
            (module / name).write_text('fixture')
        (module / 'software.py').write_text('def accept_trial(): pass')
        record = json.loads((self.base / 'build.json').read_bytes())
        record['package_sha256'] = sw.table(app)
        (self.base / 'build.json').write_text(json.dumps(record))
        (self.base / 'env/bin').mkdir()
        (self.base / 'env/bin/python').symlink_to(sys.executable)
        (self.base / 'run').write_text('exit 19\n')
        self.up = sw.Software(self.base)
        self.up.select('install', self.review())
        running = self.link.resolve().parent
        current = sw.Software(running)
        current.record_start()
        with patch.dict(os.environ, PR0TECT_SYSTEMD='1'):
            current.check('previous')
            current.select('rollback', current.review[2].encode())
            trial = self.link.resolve()
            self.assertEqual(trial.name, 'trial')
            self.assertNotEqual(trial.parent, self.base)
            self.assertEqual(sw.metadata(trial.parent)['previous'], running.name)
            self.assertEqual(sw.metadata(self.base), record)
            self.assertFalse((self.base / 'trial').exists())
            self.assertEqual(sw.table(trial.parent / 'app'), record['package_sha256'])
            self.assertNotEqual(trial.parent / 'env', self.base / 'env')
            # Run the actual launcher against the synthetic failing script.
            # It must rearm the current build before running the old one.
            with subprocess.Popen(['/bin/bash', str(self.link)], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as process:
                self.assertEqual(process.wait(timeout=8), 19)
            self.assertEqual(self.link.resolve(), running / 'run')
            current.record_start()
            self.assertEqual(current.status()['history'][0]['action'], 'different')
            # A second staged rollback may be accepted only after healthy startup.
            (self.base / 'run').write_text('exit 0\n')
            current.check('previous')
            current.select('rollback', current.review[2].encode())
            trial = self.link.resolve()
            with subprocess.Popen(['/bin/bash', str(self.link)], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as process:
                self.assertEqual(process.wait(timeout=8), 0)
            manager = sw.Software(trial.parent)
            with patch.dict(os.environ, PR0TECT_TRIAL=str(trial.parent)), patch('signal.alarm'):
                sw.accept_trial(manager, SimpleNamespace(is_serving=lambda: True),
                                SimpleNamespace(failed={}, routes={}))
            self.assertEqual(self.link.resolve(), trial.parent / 'run')
            manager.record_start()
            self.assertEqual(manager.status()['history'][0]['action'], 'reverted')
            self.assertEqual(manager.previous, running)
            self.assertEqual(sw.metadata(self.base), record)
            self.assertEqual((self.base / 'run').read_text(), 'exit 0\n')

    def test_managed_rollback_refuses_legacy_target_without_startup_acceptance(self):
        module = self.base / 'app/pr0tect'
        (module / 'ui').mkdir()
        for name in ('operators.py', 'management.py', 'service_state.py', 'ui/login.html'):
            (module / name).write_text('fixture')
        record = sw.metadata(self.base)
        record['package_sha256'] = sw.table(self.base / 'app')
        (self.base / 'build.json').write_text(json.dumps(record))
        self.up = sw.Software(self.base)
        self.up.select('install', self.review())
        running = self.link.resolve().parent
        current = sw.Software(running)
        before = set(self.root.glob('update-*'))
        with patch.dict(os.environ, PR0TECT_SYSTEMD='1'):
            current.check('previous')
            with self.assertRaisesRegex(sw.UpdateError, 'cannot verify startup and fall back safely'):
                current.select('rollback', current.review[2].encode())
        self.assertEqual(self.link.resolve(), running / 'run')
        self.assertEqual(set(self.root.glob('update-*')), before)

    def test_wrong_expired_replayed_and_wrong_operation(self):
        code = self.review()
        for op, attempt in [('install', b'bad'), ('install', code)]:
            with self.assertRaises(sw.Invalid):
                self.up.select(op, attempt)
        with self.assertRaises(sw.Invalid):
            self.up.select("rollback", self.review())
        code = self.review()
        with patch.object(sw.time, 'monotonic', return_value=float('inf')), self.assertRaises(sw.Invalid):
            self.up.select('install', code)
        self.run_test.assert_not_called()
        self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_browser_confirmation_is_bound_to_particular_session(self):
        session = b'a' * 32
        for other in (None, b'b' * 32):
            review = self.up.check('check', session)
            with self.assertRaises(sw.Invalid):
                self.up.select('install', review['ticket'].encode(), browser_session=other)
            self.assertEqual(self.link.resolve(), self.base / 'run')
        review = self.up.check('check', session)
        with patch.object(sw.time, 'monotonic', return_value=float('inf')), self.assertRaises(sw.Invalid):
            self.up.select('install', review['ticket'].encode(), browser_session=session)
        self.run_test.assert_not_called()
        review = self.up.check('check', session)
        self.up.select('install', review['ticket'].encode(), browser_session=session)
        self.assertTrue(self.up.status()['restart'])
        with self.assertRaises(sw.Invalid):
            self.up.select('install', review['ticket'].encode(), browser_session=session)
        self.run_test.assert_called_once()

    def test_failure_preserves_working_build(self):
        for name in ('pr0tect/__main__.py', 'requirements.txt'):
            file = self.app / name
            old = file.read_bytes()
            file.write_bytes(b'changed')
            with self.assertRaises(sw.Invalid):
                self.up.select('install', self.review())
            file.write_bytes(old)
        self.run_test.assert_not_called()
        self.run_test.side_effect = subprocess.TimeoutExpired('test', 60)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.up.select('install', self.review())
        self.assertFalse(list(self.root.glob('update-*')))
        self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_scope_and_path(self):
        for field, value in [('project', 'wrong'), ('revision', '../other'), ('package_sha256', '')]:
            with patch.dict(self.doc, {field: value}), self.assertRaises(sw.Invalid):
                self.up.check('check')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr(f'pr0tect-{self.revision}/pr0tect/../../outside', b'bad')
        with self.assertRaises(sw.Invalid):
            sw.unpack(buf.getvalue(), self.revision, self.root / 'dest')
        self.assertFalse((self.root / 'outside').exists())

    def test_stale_manifest_never_becomes_an_update(self):
        for self.status in ('behind', 'diverged', 'identical'):
            with self.assertRaises(sw.Invalid):
                self.up.check('check')
            self.assertIsNone(self.up.review)
        self.run_test.assert_not_called()

    def test_branch_fallback_never_authorizes_install(self):
        for doc, result in [(self.doc,'differs'), (dict(self.doc, **self.up.current),'matches')]:
            sw.download.side_effect = [sw.UpdateError('API unavailable.'), json.dumps(doc).encode()]
            report = self.up.check('check')
            self.assertEqual(report['state'],'limited')
            self.assertIn(result,report['message'])
            self.assertIsNone(self.up.review)
            self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_request_reports_local_mismatch_without_network(self):
        import asyncio
        (self.base / 'app/extra').write_text('unexpected')
        result = asyncio.run(self.up.request('check', b''))
        self.assertIn('Installed files differ', result['message'])
        sw.download.assert_not_called()

    def test_review_errors_never_echo_codes_or_exceptions(self):
        import asyncio
        result = asyncio.run(self.up.request('install', b'private-input'))
        self.assertIn('Review expired', result['message'])
        self.assertNotIn('private-input', result['message'])
        sw.download.side_effect = OSError('private-path')
        result = asyncio.run(self.up.request('check', b''))
        self.assertNotIn('private-path', str(result))
        self.assertEqual(self.link.resolve(), self.base / 'run')


class Network(unittest.TestCase):
    def test_github_failures(self):
        from unittest.mock import MagicMock
        import socket
        import ssl
        from urllib.error import URLError, HTTPError
        for error, expected, attempts in [
            (URLError(socket.gaierror('hidden')), 'resolve', 2),
            (URLError(ssl.SSLError('hidden')), 'TLS', 1),
            (TimeoutError('hidden'), 'outbound HTTPS', 2),
            (HTTPError(sw.HEAD, 403, 'hidden', {'X-RateLimit-Remaining':'0'}, None), 'rate limit', 1),
            (HTTPError(sw.HEAD, 404, 'hidden', {}, None), 'HTTP 404', 1),
        ]:
            with patch.object(sw.urllib.request, 'build_opener') as opener, patch.object(sw.time, 'sleep'):
                opener.return_value.open.side_effect = error
                with self.assertRaisesRegex(sw.UpdateError, expected) as caught:
                    sw.download(sw.HEAD, 100)
                self.assertNotIn('hidden', str(caught.exception))
                self.assertEqual(opener.return_value.open.call_count, attempts)
        with patch.object(sw.urllib.request, 'build_opener') as opener, patch.object(sw.time, 'sleep'):
            response = MagicMock()
            response.__enter__.return_value.status = 200
            response.__enter__.return_value.read.return_value = b'ok'
            opener.return_value.open.side_effect = [TimeoutError(),response]
            self.assertEqual(sw.download(sw.HEAD, 100), b'ok')


@unittest.skipUnless(sys.platform.startswith('linux'), 'The service launcher requires Linux.')
class TrialLaunch(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.previous = self.root / 'previous'
        self.previous.mkdir()
        (self.previous / 'run').write_text('echo previous')
        self.dest = self.root / 'candidate'
        (self.dest / 'env/bin').mkdir(parents=True)
        (self.dest / 'env/bin/python').symlink_to(sys.executable)
        (self.dest / 'app').mkdir()
        (self.dest / 'app/file').write_text('fixed')
        (self.dest / 'build.json').write_text(json.dumps(dict(previous=self.previous.name,
            revision='b'*40, package_sha256=sw.table(self.dest / 'app'))))
        self.link = self.root / 'start'
        self.link.symlink_to(sw.trial_launcher(self.dest, self.previous))
        self.env = dict(os.environ, PR0TECT_SYSTEMD='1')
        self.server = SimpleNamespace(is_serving=lambda: True)
        self.web = SimpleNamespace(failed={}, routes={})

    def launch(self):
        return subprocess.run(['/bin/bash', self.link], env=self.env, timeout=8,
                              capture_output=True, text=True)

    def test_crash_rearms_previous_before_candidate_runs(self):
        (self.dest / 'run').write_text('test "$PR0TECT_TRIAL" = "$1" || exit 73\nexit 19\n')
        failed = subprocess.run(['/bin/bash', self.link, self.dest], env=self.env,
                                capture_output=True, timeout=8)
        self.assertEqual(failed.returncode, 19)
        self.assertEqual(self.link.resolve(), self.previous / 'run')
        self.assertEqual(self.launch().stdout.strip(), 'previous')

    def test_only_healthy_unchanged_candidate_can_commit(self):
        (self.dest / 'run').write_text('echo trial')
        self.assertEqual(self.launch().stdout.strip(), 'trial')
        manager = sw.Software(self.dest)
        with patch.dict(os.environ, PR0TECT_SYSTEMD='1', PR0TECT_TRIAL=str(self.dest)):
            self.web.failed = {'route': 'unavailable'}
            with self.assertRaises(sw.Invalid):
                sw.accept_trial(manager, self.server, self.web)
            self.assertEqual(self.link.resolve(), self.previous / 'run')
            self.web.failed.clear()
            (self.dest / 'app/file').write_text('changed')
            with self.assertRaises(sw.Invalid):
                sw.accept_trial(manager, self.server, self.web)
            self.assertEqual(self.link.resolve(), self.previous / 'run')
            (self.dest / 'app/file').write_text('fixed')
            with patch('signal.alarm') as alarm:
                sw.accept_trial(manager, self.server, self.web)
                alarm.assert_called_once_with(0)
            self.assertEqual(self.link.resolve(), self.dest / 'run')
            self.assertNotIn('PR0TECT_TRIAL', os.environ)
