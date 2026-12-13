"""Exercise the streamed installer in an isolated home. Requires Linux with venv and port 8787."""
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
URL = 'http://127.0.0.1:8787'


def call(method, path, headers=None):
    client = http.client.HTTPConnection('127.0.0.1', 8787, timeout=15)
    try:
        client.request(method, path, headers=headers or {})
        with client.getresponse() as reply:
            if reply.status != 200:
                raise RuntimeError(f'{method} {path} returned {reply.status}')
            return reply.read()
    finally:
        client.close()


class DemoInstall(unittest.TestCase):
    def check_dashboard(self):
        page = call('GET', '/')
        data = json.loads(re.search(rb'type="application/json">(.*?)</script>', page)[1])
        self.assertEqual(data['version'], 2)
        self.assertEqual(len(data['options']), 8)
        self.assertEqual(data['workflows']['passed'], 6)
        self.assertEqual(data['intel']['leads'], 124)
        self.assertEqual(data['intel']['gaps']['Incomplete inspection'], 16)
        self.assertEqual({x['deployment'] for x in data['certificates']},
                         {'unknown', 'serving', 'upstream'})
        self.assertFalse(data['decoy']['active'])
        self.assertEqual(data['decoy']['count'], 0)
        self.assertEqual(len(data['runs']), 12)
        self.assertEqual(sum(len(run['items']) for run in data['runs']), 134)
        updated = json.loads(call('POST', '/api/run/mixed', {
            'Origin': URL, 'X-Pr0tect-Session': data['token']
        }))
        self.assertEqual(len(updated['runs']), 13)
        items = updated['runs'][-1]['items']
        self.assertEqual([item['status'] for item in items], [200] * 7 + [421])
        self.assertEqual(sum(bool(item['matches']) for item in items), 3)

    def test_install_and_restart(self):
        import ensurepip  # noqa: F401 - fail early so this check never needs apt
        import sqlite3
        import ssl
        import venv

        installer = (ROOT / 'scripts/lab_package.sh').read_bytes()
        revision = re.search(rb"REVISION = '([a-f0-9]{40})'", installer)[1].decode()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'fresh user'
            canary = home / '.pr0tect' / 'existing-file'
            canary.parent.mkdir(parents=True)
            canary.write_text('unchanged')
            start = home / '.local/share/pr0tect-demo/start'
            archive = home / 'source.zip'
            # Use the checked out files if this is the pinned version, or provide its ZIP.
            if 'PR0TECT_DEMO_ARCHIVE' in os.environ:
                archive = Path(os.environ['PR0TECT_DEMO_ARCHIVE']).resolve()
            else:
                subprocess.run(['git', 'archive', '--format=zip', f'--prefix=pr0tect-{revision}/',
                                '-o', str(archive), 'HEAD', 'pr0tect', 'examples', 'requirements.txt'],
                               cwd=ROOT, check=True)
            env = dict(os.environ, HOME=str(home), TMPDIR=str(home), PR0TECT_DEMO_ARCHIVE=str(archive))
            for key in ('DISPLAY', 'WAYLAND_DISPLAY', 'PYTHONPATH', 'VIRTUAL_ENV'):
                env.pop(key, None)
            with ZipFile(archive) as source, ZipFile(home / 'bad.zip', 'w') as bad:
                for item in source.infolist():
                    value = source.read(item)
                    bad.writestr(item, value + b'changed' if item.filename.endswith('/lab.py') else value)
            invalid = subprocess.run(['bash'], input=installer, cwd=home, capture_output=True, timeout=30,
                                     env=dict(env, PR0TECT_DEMO_ARCHIVE=str(home / 'bad.zip')))
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn(b'verification failed', invalid.stderr)
            self.assertFalse(start.exists())
            for mode in ('fresh', 'repeat', 'restart'):
                if mode != 'fresh':
                    env.update(PR0TECT_DEMO_ARCHIVE=str(home / 'unavailable'), PIP_NO_INDEX='1')
                log = home / 'run.log'
                with self.subTest(mode=mode), log.open('w') as output:
                    command = [str(start)] if mode == 'restart' else ['bash']
                    process = subprocess.Popen(command, env=env, cwd=home, stdin=subprocess.PIPE,
                                               stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
                    try:
                        with process.stdin:
                            if mode != 'restart':
                                process.stdin.write(installer)
                        deadline = time.monotonic() + 180
                        while process.poll() is None and time.monotonic() < deadline:
                            if URL in log.read_text():
                                break
                            time.sleep(0.1)
                        self.assertIn(URL, log.read_text(), log.read_text())
                        if mode == 'repeat':
                            self.assertIn('existing build', log.read_text())
                        self.check_dashboard()
                    finally:
                        if process.poll() is None:
                            os.killpg(process.pid, signal.SIGINT)
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()
                            raise
                    self.assertFalse(list(home.rglob('*.sqlite3')))
                    self.assertFalse(list(home.glob('pr0tect-*/state/**/*.pem')))
                    self.assertEqual(canary.read_text(), 'unchanged')


if __name__ == '__main__':
    unittest.main()
