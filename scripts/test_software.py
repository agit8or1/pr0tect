"""Exercise update review and atomic switch without external network access."""
import asyncio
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
        self.git = self.enterContext(patch.object(sw,'git',side_effect=sw.UpdateError('not installed')))
        self.enterContext(patch.object(sw, 'download', side_effect=self.fetch))
        self.run_test = self.enterContext(patch.object(subprocess, 'run'))
        self.enterContext(patch('builtins.print'))

    def signed(self, result='reviewed'):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from pr0tect.publisher import public
        from sign_review import prepare
        publisher, reviewer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.up.trust_path = self.root / 'release-trust.json'
        self.cfg = dict(publisher=public(publisher), reviewer=public(reviewer), revoked=[])
        self.policy = self.enterContext(patch.object(sw.release_trust, 'policy',
                                                     side_effect=lambda path: json.loads(json.dumps(self.cfg))))
        (self.app / 'pr0tect/release_trust.py').write_text('# verification')
        files = {str(f.relative_to(self.app)): hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in self.app.rglob('*') if f.is_file()}
        self.doc.update(files=files, requirements={}, package_sha256=sw.table(self.app))
        self.packet = prepare(self.doc, reviewer, publisher=public(publisher), result=result,
                              findings=b'private review', signature=prepare(self.doc, publisher)['build_signature'])

    def test_signed_install_retains_review_and_blocks_unsigned_rollback(self):
        self.signed()
        self.up.browser = True
        response = self.up.check('check')
        self.assertEqual(response['reviewed_at'], self.packet['assessment']['reviewed_at'])
        self.up.select('install', response['ticket'].encode())
        new = sw.Software(self.link.resolve().parent)
        new.trust_path = self.up.trust_path
        self.assertEqual(new.status()['running_review'], response['reviewed_at'])
        self.assertNotIn(self.cfg['publisher'], json.dumps(new.status()))
        self.assertEqual(new.check('check')['state'], 'current')
        with self.assertRaises(sw.UpdateError):
            new.check('previous')
        self.cfg = None
        self.assertEqual(new.status()['trust'], 'blocked')
        with self.assertRaises(sw.UpdateError):
            new.check('check')

    def test_open_review_blocked(self):
        self.signed('findings-open')
        with self.assertRaises(sw.UpdateError):
            self.up.check('check')
        self.run_test.assert_not_called()

    def test_revocation_during_review(self):
        self.signed()
        code = self.review()
        self.cfg['revoked'].append(self.revision)
        with self.assertRaises(sw.UpdateError):
            self.up.select('install', code)
        with self.assertRaises(sw.UpdateError):
            self.up.check('check')
        self.run_test.assert_not_called()

    def test_key_rotation_during_probe(self):
        self.signed()
        self.run_test.side_effect = lambda *a, **kw: self.cfg.update(reviewer='f'*64)
        with self.assertRaises(sw.UpdateError):
            self.up.select('install', self.review())
        self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_invalid_release_file_or_signature(self):
        self.signed()
        original = self.packet
        for packet in (None, dict(original, build_signature='0'*128),
                       dict(original, review_signature='0'*128), dict(original, extra=True)):
            self.packet = packet
            with self.assertRaises(sw.UpdateError):
                self.up.check('check')
        self.packet = original
        self.doc['files']['requirements.txt'] = '1'*64
        with self.assertRaises(sw.UpdateError):
            self.up.check('check')
        self.run_test.assert_not_called()

    def test_malformed_local_policy_never_allows_update(self):
        path = self.up.trust_path = self.root / 'release-trust.json'
        path.write_text('{}')
        self.assertEqual(self.up.status()['trust'], 'blocked')
        path.unlink()
        path.symlink_to(self.base / 'run')
        with self.assertRaises(sw.UpdateError):
            self.up.check('check')
        self.run_test.assert_not_called()

    def test_offline_packet(self):
        self.signed()
        with patch.object(sw.release_trust, 'local_file', return_value=json.dumps(self.packet).encode()) as read:
            self.packet = None
            self.review()
            read.assert_called_once_with(self.root / 'reviews' / (self.revision + '.json'), 4096)

    def fetch(self, url, limit):
        if url == sw.EVIDENCE.format('c'*40):
            return json.dumps(self.packet).encode()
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

    def test_candidate_reports_real_test_steps(self):
        code = self.review()
        self.up.browser = True
        stages = []
        self.run_test.side_effect = lambda *a, **kw: stages.append(self.up.progress)
        self.up.select('install', code)
        self.assertEqual(stages, ['Testing the candidate gateway', 'Testing the WAF worker and local rules'])
        self.assertIn('Switching', self.up.progress)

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
        for name in ('operators.py', 'management.py', 'service_state.py', 'live.py', 'managed.py', 'ui/managed.html', 'ui/managed.js', 'ui/admin.js', 'ui/listeners.js', 'ui/login.html'):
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

    def test_web_review_bound_to_admin_and_single_use(self):
        self.up.browser = True
        async def exercise():
            calls = []
            async def confirm():
                calls.append(True)
                return len(calls)>1
            async def review():
                state = await self.up.request('check',b'',session=b'one')
                self.assertNotIn('ticket', self.up.status())
                return state['ticket'].encode()
            async def select(ticket, session=b'one'):
                return (await self.up.request('install',ticket,session=session,verify=confirm))['state']
            ticket = await review()
            self.assertEqual(await select(ticket,b'two'),'error')
            self.assertEqual(await select(b'wrong'),'error')
            self.assertFalse(calls)
            self.assertEqual(await select(ticket),'error')
            self.assertEqual(await select(ticket),'error')
            self.assertEqual(len(calls),1)
            self.assertFalse(self.up.status()['restart'])
            self.assertEqual(await select(await review()),'restart')
            self.assertEqual(self.run_test.call_count,2)
        asyncio.run(exercise())

    def test_web_worker_failure_preserves_previous_launcher(self):
        self.up.browser = True
        self.up.check('check')
        self.run_test.side_effect = [None,subprocess.TimeoutExpired('probe',45)]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.up.select('install',self.up.review[2].encode())
        self.assertEqual(self.link.resolve(),self.base/'run')

    def test_changed_runtime_rejects_flags_and_uses_private_env(self):
        path=self.app/'requirements.txt'
        path.write_text('--extra-index-url https://example.invalid')
        with self.assertRaises(sw.UpdateError):
            sw.prepare_environment(self.app.parent,self.base)
        self.run_test.assert_not_called()
        path.write_text('h11==0.16.0')
        sw.prepare_environment(self.app.parent,self.base)
        self.assertEqual(self.run_test.call_count,3)
        self.assertIn('--only-binary=:all:',self.run_test.call_args_list[1].args[0])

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

    def test_channels_isolated(self):
        self.assertEqual(self.up.status()['channel'],'main')
        for version in ('0.1.0-beta.9','0.1.0-beta.10','0.1.0-beta.11.dev.1','0.1.0','dev','0.1.0-beta.10.dev.test',None):
            self.assertEqual(sw.channel_for(version),'main')
        with self.assertRaises(sw.Invalid):
            sw.git_tip('other')
        folder=self.base/'app'
        (folder/'pr0tect/releases.json').write_text(json.dumps(dict(versions=[dict(version='0.1.0-beta.10.dev.4')])))
        record=sw.metadata(self.base)
        record['package_sha256']=sw.table(folder)
        (self.base/'build.json').write_text(json.dumps(record))
        dev=sw.Software(self.base)
        self.assertEqual(dev.status()['channel'],'development')
        self.assertEqual(self.up.status()['channel'],'main')
        tip='c'*40
        ref='refs/heads/development'
        self.git.side_effect=[tip+'\t'+ref,'','',tip,'a'*40,self.revision]
        self.assertEqual(dev.check('check')['state'],'review')
        self.assertEqual(self.git.call_args_list[0].args[-1],ref)
        self.assertEqual(self.git.call_args_list[2].args[-1],ref)
        self.git.side_effect=sw.UpdateError('Git unavailable')
        urls=[]
        def fallback(url,limit):
            urls.append(url)
            if url==sw.API+'/git/ref/heads/development':
                raise sw.UpdateError('Rate limited')
            self.assertEqual(url,sw.MANIFEST.format(ref))
            return json.dumps(self.doc).encode()
        with patch.object(sw,'download',side_effect=fallback):
            self.assertEqual(dev.check('check')['state'],'limited')
            self.assertEqual(len(urls),2)
            self.assertIsNone(dev.review)
        with patch.object(sw,'download',return_value=json.dumps(dict(ref=sw.REF,object=dict(sha=tip))).encode()):
            with self.assertRaises(sw.Invalid):
                dev.check('check')
        self.assertIsNone(dev.review)

    def test_git_only_check_and_review(self):
        tip = 'c'*40
        self.git.side_effect = [tip+'\t'+sw.REF]
        with patch.dict(self.doc, **self.up.current):
            self.assertEqual(self.up.check('check')['state'],'current')
        sw.download.assert_called_once_with(sw.MANIFEST.format(tip),256*1024)
        sw.download.reset_mock()
        self.git.side_effect = [tip+'\t'+sw.REF,'','',tip,'a'*40,self.revision]
        self.assertEqual(self.up.check('check')['state'],'review')
        sw.download.assert_called_once_with(sw.MANIFEST.format(tip),256*1024)

    def test_moved_or_diverged_head_never_approved(self):
        tip = 'c'*40
        for output in [['d'*40], [tip,'d'*40], [tip,'a'*40,'d'*40]]:
            self.git.side_effect = [tip+'\t'+sw.REF,'','',*output]
            with self.assertRaises(sw.Invalid):
                self.up.check('check')
            self.assertIsNone(self.up.review)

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
