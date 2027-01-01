"""Explicit updates of the standalone Linux preview. No arbitrary repositories or shell input."""
import asyncio
from contextlib import closing
from datetime import datetime, timezone
import sqlite3
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import urllib.error
import socket
import ssl
import http.client
import zipfile

from . import __version__
from .profile import Invalid, _unique

PROJECT = 'agit8or1/pr0tect'
BRANCH = 'codex/p1-service-inventory'
API = f'https://api.github.com/repos/{PROJECT}'
HEAD = f'{API}/git/ref/heads/{BRANCH}'
MANIFEST = f'https://raw.githubusercontent.com/{PROJECT}/' + '{}/docs/build-subject.json'
ARCHIVE = f'https://codeload.github.com/{PROJECT}/zip/'
LIMIT = 4 * 1024 * 1024


def require(condition):
    if not condition:
        raise Invalid('Preview update verification failed.')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Invalid('Update redirects are disabled.')


class UpdateError(Invalid):
    """Only fixed, operator-safe messages may be returned to the UI."""


def download(url, limit):
    opener = urllib.request.build_opener(NoRedirect())
    host = urllib.parse.urlsplit(url).hostname
    for attempt in range(2):
        try:
            with opener.open(url, timeout=15) as response:
                require(response.status == 200)
                value = response.read(limit + 1)
                require(0 < len(value) <= limit)
                return value
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 429 or (exc.code == 403 and exc.headers.get('X-RateLimit-Remaining') == '0'):
                raise UpdateError(f'{host} rate limit reached. Try again later.') from None
            if exc.code not in (502, 503, 504) or attempt:
                raise UpdateError(f'{host} returned HTTP {exc.code}. Check access to the GitHub preview.') from None
        except (OSError, http.client.HTTPException) as exc:
            cause = getattr(exc, 'reason', exc)
            if isinstance(cause, ssl.SSLError):
                raise UpdateError(f'TLS verification failed for {host}. Check VM time and trusted certificates.') from None
            if attempt:
                if isinstance(cause, socket.gaierror):
                    raise UpdateError(f'Cannot resolve {host}. Check DNS on the VM.') from None
                raise UpdateError(f'Cannot reach {host}. Check outbound HTTPS from the VM.') from None
        time.sleep(0.5)


def table(folder):
    result = hashlib.sha256()
    for path in sorted(folder.rglob('*')):
        require(not path.is_symlink())
        if path.is_file():
            name = path.relative_to(folder).as_posix()
            checksum = hashlib.sha256(path.read_bytes()).hexdigest()
            result.update((name + '\0' + checksum + '\n').encode())
    return result.hexdigest()


def unpack(raw, revision, folder):
    prefix = 'pr0tect-' + revision + '/'
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            require(item.filename.startswith(prefix))
            name = item.filename[len(prefix):]
            if name.split('/')[0] not in ('pr0tect', 'examples', 'requirements.txt'):
                continue
            require(all(re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]*', s) for s in name.split('/')))
            require(not stat.S_ISLNK(item.external_attr >> 16))
            total += item.file_size
            require(total <= LIMIT)
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as dest:
                dest.write(archive.read(item))
    require((folder / 'pr0tect/__main__.py').is_file())


def identity(doc):
    revision, checksum = doc['revision'], doc['package_sha256']
    require(re.fullmatch('[0-9a-f]{40}', revision) and re.fullmatch('[0-9a-f]{64}', checksum))
    return dict(revision=revision, package_sha256=checksum)


def metadata(folder):
    path = folder / 'build.json'
    require(not folder.is_symlink() and not path.is_symlink() and
            path.is_file() and path.stat().st_size <= 16384)
    return json.loads(path.read_bytes(), object_pairs_hook=_unique)


def launch_build(root, path):
    # Status is metadata only. Package hashes are verified during update review
    # and selection, and again during acceptance of a trial.
    require(path.name in ('run', 'trial') and path.parent.parent == root)
    require(not path.parent.is_symlink() and not path.is_symlink() and path.is_file())
    require(not (path.parent / 'app').is_symlink() and (path.parent / 'app').is_dir())
    return dict(identity(metadata(path.parent)), version=version_of(path.parent), launcher=path.name)


def installed():
    root = Path.home() / '.local/share/pr0tect-demo'
    release = Path(__file__).resolve().parents[2]
    if release.parent != root or os.geteuid() == 0:
        return None
    try:
        mode = root.lstat()
        require(stat.S_ISDIR(mode.st_mode) and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077)
        return Software(release)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def trial_launcher(dest, previous):
    """Arm the last known launcher before executing a one-shot systemd candidate."""
    require(dest.parent == previous.parent and dest != previous)
    require(re.fullmatch('[a-zA-Z0-9_-][a-zA-Z0-9._-]*', previous.name))
    path = dest / 'trial'
    with path.open('x') as out:
        out.write("""#!/bin/bash
set -euo pipefail
umask 077
trial="$(readlink -f "$0")"
dir="$(dirname "$trial")"
root="$(dirname "$dir")"
previous="$root/@PREVIOUS@/run"
[[ -f "$previous" && ! -L "$previous" && "$root/start" -ef "$trial" ]]
tmp="$(mktemp -d "$root/.fallback.XXXXXXXX")"
trap 'rm -f -- "$tmp/start"; rmdir -- "$tmp"' EXIT
ln -s -- "$previous" "$tmp/start"
mv -Tf -- "$tmp/start" "$root/start"
rmdir -- "$tmp"
trap - EXIT
export PR0TECT_TRIAL="$dir"
exec "$dir/env/bin/python" -I -c 'import os,signal,sys;signal.alarm(120);os.execv("/bin/bash",["bash",*sys.argv[1:]])' "$dir/run" "$@"
""".replace('@PREVIOUS@', previous.name))
        out.flush()
        os.fsync(out.fileno())
    path.chmod(0o700)
    return path


def accept_trial(manager, server, web):
    """Commit the launcher only after the authenticated service binds its listeners."""
    import signal
    trial = os.environ.get('PR0TECT_TRIAL')
    if not trial:
        return
    require(os.environ.get('PR0TECT_SYSTEMD') == '1' and manager and str(manager.release) == trial)
    require(manager.previous and manager.link.is_symlink() and
            manager.link.resolve() == manager.previous / 'run')
    require(server.is_serving() and web is not None and not web.failed)
    require(all(route.server and route.server.is_serving() for route in web.routes.values()))
    require(table(manager.release / 'app') == manager.current['package_sha256'])
    with tempfile.TemporaryDirectory(dir=manager.root) as temp:
        link = Path(temp) / 'start'
        link.symlink_to(manager.release / 'run')
        os.replace(link, manager.link)
    signal.alarm(0)
    os.environ.pop('PR0TECT_TRIAL', None)


def version_of(release):
    """Legacy builds may predate numbered versions."""
    try:
        manifest = release / 'app/pr0tect/releases.json'
        if manifest.is_symlink() or manifest.stat().st_size > 262144:
            return None
        value = json.loads(manifest.read_bytes())['versions'][0]['version']
        if isinstance(value, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?', value):
            return value
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError):
        pass
    return None


class Software:
    def __init__(self, release):
        self.release = release
        self.root = release.parent
        self.link = self.root / 'start'
        record = metadata(release)
        self.current = identity(record)
        self.previous = None
        if 'previous' in record:
            name = record['previous']
            require(re.fullmatch('[a-zA-Z0-9_-][a-zA-Z0-9._-]*', name))
            self.previous = self.root / name
        self.lock = asyncio.Lock()
        self.review = None
        self.history = []
        self.history_error = False

    def record(self, action, build, version):
        # Keep operational history outside replaceable application packages.
        # Failure here must not undo a completed launcher switch.
        try:
            path = self.root / 'build-history.sqlite'
            if path.is_symlink():
                raise OSError
            with closing(sqlite3.connect(path, timeout=1)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA trusted_schema=OFF')
                db.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at TEXT, '
                           'action TEXT, version TEXT, revision TEXT, digest TEXT)')
                last = db.execute('SELECT action, revision FROM events ORDER BY id DESC LIMIT 1').fetchone()
                if action == 'started' and last and last['action'] in ('install', 'rollback'):
                    if last['revision'] != build['revision']:
                        action = 'different'
                    else:
                        action = 'updated' if last['action'] == 'install' else 'reverted'
                if not (action == 'started' and last and last['revision'] == build['revision']
                        and last['action'] in ('started', 'updated', 'reverted', 'different')):
                    db.execute('INSERT INTO events(at,action,version,revision,digest) VALUES(?,?,?,?,?)',
                               (datetime.now(timezone.utc).isoformat(timespec='seconds'), action,
                                version, build['revision'], build['package_sha256']))
                    db.execute('DELETE FROM events WHERE id <= (SELECT max(id)-100 FROM events)')
                rows = [dict(row) for row in db.execute(
                    'SELECT at,action,version,revision,digest FROM events ORDER BY id DESC LIMIT 100')]
            self.history = rows
            self.history_error = False
        except (sqlite3.Error, OSError):
            self.history_error = True

    def record_start(self):
        self.record('started', self.current, __version__)

    def next_launch(self):
        try:
            require(self.link.is_symlink())
            path = self.link.resolve(strict=True)
            build = launch_build(self.root, path)
            state = 'running' if path == self.release / 'run' else 'staged'
            if state == 'running':
                require(identity(build) == self.current)
            return dict(build, state=state)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            return dict(state='unavailable')

    def status(self):
        next_launch = self.next_launch()
        rollback = None
        if self.previous:
            try:
                rollback = launch_build(self.root, self.previous / 'run')
            except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                pass
        return dict(current=self.current['revision'], channel=BRANCH,
                    digest=self.current['package_sha256'], history=self.history, history_error=self.history_error,
                    next_launch=next_launch, previous_unavailable=bool(self.previous and not rollback),
                    previous_version=rollback['version'] if rollback else None,
                    rollback=rollback['revision'] if rollback else None,
                    restart=next_launch['state'] == 'staged')

    def check(self, action, browser_session=None):
        self.review = None
        launch = self.next_launch()
        if launch['state'] != 'running':
            raise UpdateError('The next launch is staged or unavailable. Confirm the launcher before another update.')
        if table(self.release / 'app') != self.current['package_sha256']:
            raise UpdateError('Installed files differ from the verified package. Inspect the VM and run the pinned repair installer.')
        if action == 'check':
            # Resolve the branch once and fetch an immutable manifest, never a cached branch file.
            try:
                ref = json.loads(download(HEAD, 16384), object_pairs_hook=_unique)
            except UpdateError as exc:
                # Branch files may be cached. Never authorize an install from this fallback.
                try:
                    raw = download(MANIFEST.format('refs/heads/' + BRANCH), 256 * 1024)
                    cached = json.loads(raw, object_pairs_hook=_unique)
                    require(cached['project'] == PROJECT and cached['schema'] == 'pr0tect-reviewed-build-v1')
                    matches = identity(cached) == self.current
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    raise exc from None
                note = ('The published manifest matches this installation.' if matches else
                        'The published manifest differs. Retry before installing.')
                return dict(state='limited', message=f'{exc} {note} Latest revision unconfirmed.')
            tip = ref['object']['sha']
            require(ref['ref'] == 'refs/heads/' + BRANCH and re.fullmatch('[a-f0-9]{40}', tip))
            doc = json.loads(download(MANIFEST.format(tip), 256 * 1024), object_pairs_hook=_unique)
            require(doc['project'] == PROJECT and doc['schema'] == 'pr0tect-reviewed-build-v1')
            target = identity(doc)
            if target['package_sha256'] == self.current['package_sha256']:
                return dict(state='current')
            current = self.current['revision']
            url = f"{API}/compare/{current}...{target['revision']}?per_page=1"
            comparison = json.loads(download(url, 8 * 1024 * 1024), object_pairs_hook=_unique)
            if comparison['status'] != 'ahead' or comparison['merge_base_commit']['sha'] != current:
                raise UpdateError('GitHub could not confirm a newer descendant of this build. No downgrade was selected.')
        else:
            require(action == 'previous' and self.previous)
            try:
                target = identity(launch_build(self.root, self.previous / 'run'))
            except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                raise UpdateError('The rollback build is unavailable. Keep the current service running and inspect the private package storage.') from None
        code = secrets.token_hex(6)
        operation = 'install' if action == 'check' else 'rollback'
        self.review = (operation, target, code, time.monotonic() + 180, browser_session)
        result = dict(state='review', operation=operation, **target)
        if browser_session is None:
            print(f"pr0tect {operation} {target['revision']} · one-time code {code}", flush=True)
        else:
            result['ticket'] = code
        return result

    def select(self, operation, code, *, requires_screen=False, requires_pause=False, requires_probe_path=False,
               browser_session=None):
        import fcntl
        review, self.review = self.review, None
        if not (review and operation == review[0] and time.monotonic() < review[3]
                and review[4] == browser_session and hmac.compare_digest(code, review[2].encode())):
            raise UpdateError('Review expired or confirmation invalid. Start a new review in the same session within three minutes.')
        target = review[1]
        fd = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(self.next_launch()['state'] == 'running')
            require(table(self.release / 'app') == self.current['package_sha256'])
            fresh = operation == 'install'
            managed = os.environ.get('PR0TECT_SYSTEMD') == '1'
            # Never modify a historical package to make it a startup trial.
            # A managed rollback gets its own staging directory, with the
            # currently running build as the fallback if the old one fails.
            staged_copy = fresh or managed
            dest = Path(tempfile.mkdtemp(prefix='update-', dir=self.root)) if staged_copy else self.previous
            try:
                require(dest.parent == self.root and not dest.is_symlink())
                app = dest / 'app'
                if fresh:
                    unpack(download(ARCHIVE + target['revision'], 32 * 1024 * 1024), target['revision'], app)
                    require((app / 'pr0tect/software.py').is_file())
                    # Keep the verified runtime. Dependency changes need a fresh installer.
                    if (app / 'requirements.txt').read_bytes() != (self.release / 'app/requirements.txt').read_bytes():
                        raise UpdateError('This build changes Python dependencies. Use the pinned repair installer on the VM.')
                    (dest / 'env').symlink_to((self.release / 'env').resolve())
                    shutil.copy2(self.release / 'run', dest / 'run')
                    (dest / 'build.json').write_text(json.dumps(dict(target, previous=self.release.name)))
                elif managed:
                    prior = self.previous
                    require(prior and prior != self.release and prior.parent == self.root)
                    require(identity(launch_build(self.root, prior / 'run')) == target)
                    require(table(prior / 'app') == target['package_sha256'])
                    shutil.copytree(prior / 'app', app, symlinks=True)
                    (dest / 'env').symlink_to((prior / 'env').resolve(strict=True))
                    shutil.copy2(prior / 'run', dest / 'run')
                    (dest / 'build.json').write_text(json.dumps(dict(target, previous=self.release.name)))
                require(not app.is_symlink() and table(app) == target['package_sha256'])
                if managed:
                    if not all((app / 'pr0tect' / file).is_file() for file in
                               ('operators.py', 'management.py', 'service_state.py', 'ui/login.html', 'software.py')):
                        raise UpdateError('The selected build does not support the installed management service. Keep the current build running.')
                    if b'def accept_trial(' not in (app / 'pr0tect/software.py').read_bytes():
                        raise UpdateError('The selected build cannot verify startup and fall back safely. Keep the current build running.')
                if requires_screen or requires_pause or requires_probe_path:
                    try:
                        capabilities = json.loads((app / 'pr0tect/releases.json').read_bytes()).get('capabilities', [])
                    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
                        capabilities = []
                    if type(capabilities) is not list:
                        capabilities = []
                    if requires_screen and 'web-basic-v1' not in capabilities:
                        raise UpdateError('The selected build does not declare the saved basic indicator pack. Keep this build running. Review the saved services and their protection before selecting another build.')
                    if requires_pause and 'web-pause-v1' not in capabilities:
                        raise UpdateError('The selected build cannot preserve paused services. Keep this build running; do not reopen a service to force an update.')
                    if requires_probe_path and 'web-probe-path-v1' not in capabilities:
                        raise UpdateError('The selected build cannot preserve custom destination health paths. Keep this build running until the saved paths can be preserved.')
                require(not (dest / 'run').is_symlink() and (dest / 'run').is_file())
                subprocess.run([str(dest / 'env/bin/python'), '-EsB', '-m', 'pr0tect', 'gateway-demo'],
                               cwd=app, timeout=60, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                require(table(app) == target['package_sha256'])
                candidate = dest / 'run'
                if managed:
                    candidate = trial_launcher(dest, self.release)
                with tempfile.TemporaryDirectory(dir=self.root) as temp:
                    link = Path(temp) / 'start'
                    link.symlink_to(candidate)
                    os.replace(link, self.link)
                self.record(operation, target, version_of(dest))
            except BaseException:
                if staged_copy and self.link.resolve().parent != dest:
                    shutil.rmtree(dest)
                raise
        finally:
            os.close(fd)
        return dict(state='restart', revision=target['revision'], history=self.history, history_error=self.history_error,
                    software=self.status())

    async def request(self, action, code, *, requires_screen=False, requires_pause=False, requires_probe_path=False,
                      browser_session=None):
        if self.lock.locked():
            return dict(state='error', message='Another update request is running. Try again shortly.')
        try:
            launch = self.next_launch()
            if launch['state'] == 'staged':
                return dict(state='restart', software=self.status())
            if launch['state'] == 'unavailable':
                return dict(state='error', message='Next-start build unavailable. Keep the current service running and inspect the private launcher before restarting.',
                            software=self.status())
            async with self.lock:
                if action in ('check', 'previous'):
                    return await asyncio.to_thread(self.check, action, browser_session)
                require(action in ('install', 'rollback'))
                return await asyncio.to_thread(self.select, action, code, requires_screen=requires_screen, requires_pause=requires_pause,
                                               requires_probe_path=requires_probe_path, browser_session=browser_session)
        except UpdateError as exc:
            message = str(exc)
        except subprocess.SubprocessError:
            message = 'The candidate gateway test failed or timed out. The running build is unchanged.'
        except OSError:
            message = 'Local update files are unavailable or locked. Check disk space, permissions and other installation tasks.'
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile, RecursionError):
            message = 'Update metadata or package verification failed. Check the pinned build before retrying.'
        return dict(state='error', message=message, software=self.status())
