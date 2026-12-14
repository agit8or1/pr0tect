"""Explicit updates of the standalone Linux preview. No arbitrary repositories or shell input."""
import asyncio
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
import urllib.request
import zipfile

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


def download(url, limit):
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(url, timeout=20) as response:
        require(response.status == 200)
        value = response.read(limit + 1)
        require(0 < len(value) <= limit)
        return value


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

    def status(self):
        return dict(current=self.current['revision'], channel=BRANCH,
                    rollback=identity(metadata(self.previous))['revision'] if self.previous else None,
                    restart=self.link.resolve() != self.release / 'run')

    def check(self, action):
        self.review = None
        require(table(self.release / 'app') == self.current['package_sha256'])
        if action == 'check':
            # Resolve the branch once and fetch an immutable manifest, never a cached branch file.
            ref = json.loads(download(HEAD, 16384), object_pairs_hook=_unique)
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
            require(comparison['status'] == 'ahead' and comparison['merge_base_commit']['sha'] == current)
        else:
            require(action == 'previous' and self.previous)
            target = identity(metadata(self.previous))
        code = secrets.token_hex(6)
        operation = 'install' if action == 'check' else 'rollback'
        self.review = (operation, target, code, time.monotonic() + 180)
        print(f"pr0tect {operation} {target['revision']} · one-time code {code}", flush=True)
        return dict(state='review', operation=operation, **target)

    def select(self, operation, code):
        import fcntl
        review, self.review = self.review, None
        require(review and operation == review[0] and time.monotonic() < review[3]
                and hmac.compare_digest(code, review[2].encode()))
        target = review[1]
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
                    unpack(download(ARCHIVE + target['revision'], 32 * 1024 * 1024), target['revision'], app)
                    require((app / 'pr0tect/software.py').is_file())
                    if os.environ.get('PR0TECT_SYSTEMD') == '1':
                        for file in ('operators.py', 'management.py', 'service_state.py', 'ui/login.html'):
                            require((app / 'pr0tect' / file).is_file())
                    # Keep the verified runtime. Dependency changes need a fresh installer.
                    require((app / 'requirements.txt').read_bytes() ==
                            (self.release / 'app/requirements.txt').read_bytes())
                    (dest / 'env').symlink_to((self.release / 'env').resolve())
                    shutil.copy2(self.release / 'run', dest / 'run')
                    (dest / 'build.json').write_text(json.dumps(dict(target, previous=self.release.name)))
                require(not app.is_symlink() and table(app) == target['package_sha256'])
                require(not (dest / 'run').is_symlink() and (dest / 'run').is_file())
                subprocess.run([str(dest / 'env/bin/python'), '-EsB', '-m', 'pr0tect', 'gateway-demo'],
                               cwd=app, timeout=60, check=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                require(table(app) == target['package_sha256'])
                with tempfile.TemporaryDirectory(dir=self.root) as temp:
                    link = Path(temp) / 'start'
                    link.symlink_to(dest / 'run')
                    os.replace(link, self.link)
            except BaseException:
                if fresh and self.link.resolve() != dest / 'run':
                    shutil.rmtree(dest)
                raise
        finally:
            os.close(fd)
        return dict(state='restart', revision=target['revision'])

    async def request(self, action, code):
        require(not self.lock.locked() and not self.status()['restart'])
        async with self.lock:
            if action in ('check', 'previous'):
                return await asyncio.to_thread(self.check, action)
            require(action in ('install', 'rollback'))
            return await asyncio.to_thread(self.select, action, code)
