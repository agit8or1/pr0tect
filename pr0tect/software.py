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

from . import __version__, release_trust
from .profile import Invalid, _unique

PROJECT = 'agit8or1/pr0tect'
BRANCH = 'main'
API = f'https://api.github.com/repos/{PROJECT}'
HEAD = f'{API}/git/ref/heads/{BRANCH}'
MANIFEST = f'https://raw.githubusercontent.com/{PROJECT}/' + '{}/docs/build-subject.json'
EVIDENCE = MANIFEST.replace('build-subject.json', 'release-evidence.json')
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
    return json.loads((folder / 'build.json').read_bytes(), object_pairs_hook=_unique)


def installed():
    root = Path.home() / '.local/share/pr0tect-demo'
    release = Path(__file__).resolve().parents[2]
    if release.parent != root or os.geteuid() == 0:
        return None
    try:
        mode = root.lstat()
        require(stat.S_ISDIR(mode.st_mode) and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077)
        return Software(release)
    except (OSError, ValueError, KeyError, TypeError):
        return None


REMOTE = f'https://github.com/{PROJECT}.git'
REF = 'refs/heads/' + BRANCH


def git(folder, *args):
    """Read public history without inheriting user remotes, credentials or hooks."""
    try:
        proxy = {k:os.environ[k] for k in ('https_proxy','HTTPS_PROXY','no_proxy','NO_PROXY') if k in os.environ}
        result = subprocess.run(['/usr/bin/git', '-c', 'http.followRedirects=false',
                                 '-c', 'core.hooksPath=/dev/null', *args],
                                cwd=folder, env=dict(PATH='/usr/bin:/bin', HOME=folder,
                                GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1',
                                GIT_CONFIG_GLOBAL='/dev/null', GIT_ALLOW_PROTOCOL='https', **proxy),
                                timeout=25, check=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return result.stdout.decode('ascii').strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise UpdateError('Cannot read GitHub history over HTTPS.') from None


def channel_for(version):
    # Only this historical preview shipped with development-channel discovery.
    return 'development' if version == '0.1.0-beta.10.dev.4' else BRANCH


def branch_ref(channel):
    require(channel in ('main','development'))
    return 'refs/heads/'+channel


def git_tip(channel=BRANCH):
    expected=branch_ref(channel)
    with tempfile.TemporaryDirectory() as folder:
        line = git(folder,'ls-remote','--exit-code','--refs',REMOTE,expected)
        sha, sep, ref = line.partition(chr(9))
        require(sep and ref == expected and re.fullmatch('[a-f0-9]{40}',sha))
        return sha


def newer(tip, current, candidate, channel=BRANCH):
    expected=branch_ref(channel)
    require(candidate != current)
    try:
        with tempfile.TemporaryDirectory() as folder:
            git(folder,'init','-q','--bare')
            git(folder,'fetch','--quiet','--no-tags','--filter=tree:0',REMOTE,expected)
            require(git(folder,'rev-parse','FETCH_HEAD') == tip)
            require(git(folder,'merge-base',current,candidate) == current)
            require(git(folder,'merge-base',candidate,tip) == candidate)
    except UpdateError:
        url = f"{API}/compare/{current}...{candidate}?per_page=1"
        comparison = json.loads(download(url, 8 * 1024 * 1024), object_pairs_hook=_unique)
        if comparison['status'] != 'ahead' or comparison['merge_base_commit']['sha'] != current:
            raise UpdateError('Cannot confirm a newer descendant of this build. No downgrade was selected.')


def prepare_environment(dest, release):
    requirements = (dest / 'app/requirements.txt').read_text().splitlines()
    packages = [line.strip() for line in requirements if line.strip() and not line.lstrip().startswith('#')]
    if not packages or not all(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]*==[0-9][a-zA-Z0-9.]*', p)
                               for p in packages):
        raise UpdateError('The update requires unsupported dependencies. The active environment is unchanged.')
    def run(python, *args):
        subprocess.run([str(python), '-I', '-m', *args], cwd=dest, timeout=120, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        run(release / 'env/bin/python', 'venv', str(dest / 'env'))
        python = dest / 'env/bin/python'
        run(python, 'pip', '--isolated', '--disable-pip-version-check', 'install',
            '--only-binary=:all:', '--no-deps', '--no-cache-dir', *packages)
        run(python, 'pip', '--isolated', 'check')
    except subprocess.SubprocessError:
        raise UpdateError('Could not prepare Python packages. Check package access and disk space. Nothing switched.') from None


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
    if hasattr(web,'items'):
        require(not any(route.error for route in web.items.values()))
    else:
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
    trust_path = None
    browser = False
    reviewer = None

    def __init__(self, release):
        self.release = release
        self.progress = None
        self.channel = channel_for(version_of(release))
        self.root = release.parent
        self.link = self.root / 'start'
        record = metadata(release)
        self.current = identity(record)
        self.require_signed = 'evidence' in record
        self.evidence = record.get('evidence')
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

    def trust(self):
        try:
            config = release_trust.policy(self.trust_path)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            self.require_signed = True
            raise UpdateError('Cannot verify local release policy. Check trusted keys and file permissions.') from None
        if config is not None:
            self.require_signed = True
        elif self.require_signed:
            raise UpdateError('Release policy missing. Restore the trusted keys before updating.')
        return config

    def authorize(self, evidence, target, config):
        if config != self.trust():
            raise UpdateError('Release policy changed. Start a new review.')
        if config is None:
            return None
        try:
            return release_trust.validate(evidence, target, config)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            raise UpdateError('Build blocked. Check publisher and reviewer signatures, findings and revoked revisions.') from None

    def status(self):
        running_review = None
        try:
            config = self.trust()
            mode = 'required' if config else 'development'
        except UpdateError:
            mode = 'blocked'
        else:
            if config and self.evidence:
                try:
                    running_review = self.authorize(self.evidence, self.current, config)
                except UpdateError:
                    pass
        return dict(current=self.current['revision'], channel=self.channel, trust=mode, running_review=running_review,
                    digest=self.current['package_sha256'], history=self.history, history_error=self.history_error,
                    previous_version=version_of(self.previous) if self.previous else None,
                    rollback=identity(metadata(self.previous))['revision'] if self.previous else None,
                    restart=self.link.resolve() != self.release / 'run')

    def check(self, action):
        self.review = None
        if table(self.release / 'app') != self.current['package_sha256']:
            raise UpdateError('Installed files differ from the verified package. Inspect the VM and run the pinned repair installer.')
        config = self.trust()
        evidence = None
        if action == 'check':
            # Resolve the branch once and fetch an immutable manifest, never a cached branch file.
            try:
                try:
                    tip = git_tip(self.channel)
                except UpdateError:
                    ref = json.loads(download(API+'/git/ref/heads/'+self.channel, 16384), object_pairs_hook=_unique)
                    tip = ref['object']['sha']
                    require(ref['ref'] == branch_ref(self.channel) and re.fullmatch('[a-f0-9]{40}', tip))
            except UpdateError as exc:
                # Branch files may be cached. Never authorize an install from this fallback.
                try:
                    raw = download(MANIFEST.format(branch_ref(self.channel)), 256 * 1024)
                    cached = json.loads(raw, object_pairs_hook=_unique)
                    require(cached['project'] == PROJECT and cached['schema'] == 'pr0tect-reviewed-build-v1')
                    matches = identity(cached) == self.current
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    raise exc from None
                note = ('The published manifest matches this installation.' if matches else
                        'The published manifest differs. Retry before installing.')
                return dict(state='limited', message=f'{exc} {note} Latest revision unconfirmed.')
            doc = json.loads(download(MANIFEST.format(tip), 256 * 1024), object_pairs_hook=_unique)
            require(doc['project'] == PROJECT and doc['schema'] == 'pr0tect-reviewed-build-v1')
            target = identity(doc)
            if config:
                try:
                    local = self.trust_path.parent / 'reviews' / (target['revision'] + '.json')
                    raw = release_trust.local_file(local, 4096)
                    if raw is None:
                        raw = download(EVIDENCE.format(tip), 4096)
                    packet = json.loads(raw, object_pairs_hook=_unique)
                except (OSError, ValueError, RecursionError):
                    raise UpdateError('Signed review unavailable for this build. No files changed.') from None
                evidence = dict(manifest=doc, packet=packet)
            reviewed_at = self.authorize(evidence, target, config)
            if target['package_sha256'] == self.current['package_sha256'] and (not config or target == self.current):
                return dict(state='current')
            newer(tip,self.current['revision'],target['revision'],self.channel)
        else:
            require(action == 'previous' and self.previous)
            previous = metadata(self.previous)
            target = identity(previous)
            evidence = previous.get('evidence')
            reviewed_at = self.authorize(evidence, target, config)
        code = secrets.token_hex(24 if self.browser else 6)
        operation = 'install' if action == 'check' else 'rollback'
        self.review = (operation, target, code, time.monotonic() + 180, evidence, config)
        if self.browser:
            return dict(state='review', operation=operation, ticket=code, reviewed_at=reviewed_at, **target)
        print(f"pr0tect {operation} {target['revision']} · one-time code {code}", flush=True)
        return dict(state='review', operation=operation, **target)

    def select(self, operation, code):
        import fcntl
        self.progress = 'Checking the selected revision and release policy'
        review, self.review = self.review, None
        if not (review and operation == review[0] and time.monotonic() < review[3]
                and hmac.compare_digest(code, review[2].encode())):
            raise UpdateError('Review expired or confirmation code incorrect. Start a new review and confirm within three minutes.')
        target = review[1]
        evidence, config = review[4:]
        self.authorize(evidence, target, config)
        fd = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(self.link.is_symlink() and not self.status()['restart'])
            require(table(self.release / 'app') == self.current['package_sha256'])
            fresh = operation == 'install'
            dest = Path(tempfile.mkdtemp(prefix='update-', dir=self.root)) if fresh else self.previous
            try:
                require(dest.parent == self.root and not dest.is_symlink())
                app = dest / 'app'
                if fresh:
                    self.progress = 'Downloading the selected package from GitHub'
                    unpack(download(ARCHIVE + target['revision'], 32 * 1024 * 1024), target['revision'], app)
                    self.progress = 'Verifying package files and checksums'
                    require((app / 'pr0tect/software.py').is_file())
                    if os.environ.get('PR0TECT_SYSTEMD') == '1':
                        for file in ('operators.py', 'management.py', 'live.py', 'managed.py', 'ui/managed.html', 'ui/managed.js', 'ui/admin.js', 'ui/listeners.js', 'ui/login.html'):
                            require((app / 'pr0tect' / file).is_file())
                    require(table(app) == target['package_sha256'])
                    self.authorize(evidence, target, config)
                    if (app / 'requirements.txt').read_bytes() != (self.release / 'app/requirements.txt').read_bytes():
                        self.progress = 'Preparing updated dependencies'
                        prepare_environment(dest, self.release)
                    else:
                        (dest / 'env').symlink_to((self.release / 'env').resolve())
                    shutil.copy2(self.release / 'run', dest / 'run')
                    record = dict(target, previous=self.release.name)
                    if config:
                        record['evidence'] = evidence
                    (dest / 'build.json').write_text(json.dumps(record))
                self.progress = 'Verifying the staged build and access controls'
                require(not app.is_symlink() and table(app) == target['package_sha256'])
                # Earlier gateways interpret every MFA-enabled operator as a platform admin.
                if self.browser and (Path.home()/'listeners/rbac-v1').exists():
                    if not (app/'pr0tect/customers.py').is_file() or not (app/'pr0tect/ui/customers.html').is_file():
                        raise UpdateError('This build lacks tenant access controls. Restore the matching pre-migration VM backup offline.')
                require(not (dest / 'run').is_symlink() and (dest / 'run').is_file())
                record = metadata(dest)
                require(identity(record) == target and record.get('evidence') == evidence)
                self.authorize(evidence, target, config)
                self.progress = 'Testing the candidate gateway'
                subprocess.run([str(dest / 'env/bin/python'), '-EsB', '-m', 'pr0tect', 'gateway-demo'],
                               cwd=app, timeout=60, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if self.browser:
                    self.progress = 'Testing the WAF worker and local rules'
                    # Load the actual packaged worker and host rules before switching.
                    probe = ('import asyncio, pr0tect.managed as m\n'
                             'async def test():\n'
                             '    engine = m.Firewall()\n'
                             '    try: await engine.start()\n'
                             '    finally: await engine.close()\n'
                             'asyncio.run(test())')
                    subprocess.run([str(dest / 'env/bin/python'), '-EsB', '-c', probe], cwd=app,
                                   timeout=45, check=True, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                require(table(app) == target['package_sha256'])
                self.progress = 'Switching the gateway launcher to the verified build'
                candidate = dest / 'run'
                if fresh and os.environ.get('PR0TECT_SYSTEMD') == '1':
                    require(b'def accept_trial(' in (app / 'pr0tect/software.py').read_bytes())
                    candidate = trial_launcher(dest, self.release)
                with tempfile.TemporaryDirectory(dir=self.root) as temp:
                    link = Path(temp) / 'start'
                    link.symlink_to(candidate)
                    require(record == metadata(dest))
                    self.authorize(evidence, target, config)
                    os.replace(link, self.link)
                self.record(operation, target, version_of(dest))
            except BaseException:
                if fresh and self.link.resolve().parent != dest:
                    shutil.rmtree(dest)
                raise
        finally:
            os.close(fd)
        return dict(state='restart', revision=target['revision'], history=self.history, history_error=self.history_error)

    async def request(self, action, code, *, session=None, verify=None):
        if self.lock.locked():
            return dict(state='error', message='Another update request is running. Try again shortly.')
        try:
            if self.status()['restart']:
                return dict(state='restart')
            async with self.lock:
                self.progress = None
                if action in ('check', 'previous'):
                    self.reviewer = session
                    return await asyncio.to_thread(self.check, action)
                require(action in ('install', 'rollback'))
                if self.browser:
                    review = self.review
                    if not (session and self.reviewer == session and verify and review
                            and review[0] == action and time.monotonic() < review[3]
                            and hmac.compare_digest(code, review[2].encode())):
                        raise UpdateError('Review expired or replaced. Review the build again in this session.')
                    self.reviewer = None
                    if not await verify():
                        self.review = None
                        raise UpdateError('Session expired. Sign in and review the build again.')
                return await asyncio.to_thread(self.select, action, code)
        except UpdateError as exc:
            message = str(exc)
        except subprocess.SubprocessError:
            message = 'The candidate gateway test failed or timed out. The running build is unchanged.'
        except OSError:
            message = 'Local update files are unavailable or locked. Check disk space, permissions and other installation tasks.'
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile, RecursionError):
            message = 'Update metadata or package verification failed. Check the pinned build before retrying.'
        return dict(state='error', message=message)
