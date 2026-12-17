#!/usr/bin/env bash
# Internal Linux packaging fixture. Pin both GitHub revision and unpacked application bytes.
pr0tect_install_demo() (
    set -euo pipefail
    umask 077
    if [[ "$(uname -s)" != Linux ]]; then
        echo 'Linux is required for this packaging check.' >&2
        exit 1
    fi
    if ! python3 -I -c 'import ensurepip, sqlite3, ssl, venv' 2>/dev/null; then
        if ! command -v apt-get >/dev/null; then
            echo 'Python 3.10+ with venv and ensurepip is required.' >&2
            exit 1
        fi
        local elevate=()
        if (( EUID != 0 )); then
            if ! command -v sudo >/dev/null; then
                echo 'Missing Python or certificate prerequisites.' >&2
                exit 1
            fi
            elevate=(sudo)
        fi
        echo 'Installing missing Python prerequisites with apt…'
        "${elevate[@]}" apt-get update
        "${elevate[@]}" apt-get install -y --no-install-recommends python3 python3-venv ca-certificates
    fi
    python3 -I - <<'PY'
import fcntl
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

REVISION = 'a49e140ecd07c5a4bb0176e5f41f25b162475d3a'
EXPECTED = '30797781d41ce720de9d3c643e603618ed6f4f506f7a4098096df2bd556777aa'
ROOT = Path.home() / '.local' / 'share' / 'pr0tect-demo'
SOURCE = 'https://codeload.github.com/agit8or1/pr0tect/zip/' + REVISION


def verify(folder):
    table = hashlib.sha256()
    for path in sorted(folder.rglob('*')):
        if path.is_symlink():
            raise SystemExit('Unexpected link in the demo application.')
        if not path.is_file():
            continue
        name = path.relative_to(folder).as_posix()
        table.update((name + '\0' + hashlib.sha256(path.read_bytes()).hexdigest() + '\n').encode())
    if table.hexdigest() != EXPECTED:
        raise SystemExit('Application verification failed. Previous install preserved.')


def unpack(archive, app):
    # Never extract scripts, git metadata, absolute paths or link targets from the ZIP.
    with ZipFile(archive) as package:
        total = 0
        for member in package.infolist():
            parts = PurePosixPath(member.filename).parts
            if member.is_dir() or len(parts) < 2 or parts[0] != 'pr0tect-' + REVISION:
                continue
            if '..' in parts or stat.S_ISLNK(member.external_attr >> 16):
                raise SystemExit('Unexpected archive path.')
            if parts[1] not in ('pr0tect', 'examples', 'requirements.txt'):
                continue
            total += member.file_size
            if total > 4 * 1024 * 1024:
                raise SystemExit('Unexpected application size.')
            target = app.joinpath(*parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as out:
                out.write(package.read(member))
    verify(app)


def install():
    if sys.version_info < (3, 10):
        raise SystemExit('Python 3.10 or later is required.')
    label = 'managed gateway' if os.environ.get('PR0TECT_INSTALL_ONLY') == '1' else 'local HTTPS demo'
    print('pr0tect  ·  ' + label + '  ·  ' + REVISION[:10], flush=True)
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SystemExit('The demo needs a private directory owned by the current user.')
    launcher = ROOT / 'start'
    if launcher.exists() and not launcher.is_symlink():
        raise SystemExit('An unrelated launcher already exists. No files changed.')
    lock = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX)
    key = REVISION[:14] + '-py' + platform.python_version()
    release = ROOT / key
    app = release / 'app'
    env = release / 'env'
    python = env / 'bin' / 'python'
    if release.is_symlink():
        raise SystemExit('Unexpected release link.')
    if release.exists():
        verify(app)
        if not (release / 'run').is_file() or not python.is_file():
            raise SystemExit('Incomplete installation. Move the affected build aside and retry.')
        print('Verified the existing build. Starting now.', flush=True)
    else:
        release.mkdir(mode=0o700)
        try:
            with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
                archive = os.environ.get('PR0TECT_DEMO_ARCHIVE')
                if not archive:
                    archive = str(Path(tmp) / 'source.zip')
                    print('[1/3] Downloading the pinned build…', flush=True)
                    subprocess.run(['curl', '-qfsSL', '--proto', '=https', '--proto-redir', '=https',
                                    '--retry', '2', '--max-time', '120', '-o', archive, SOURCE], check=True)
                unpack(archive, app)
            print('[2/3] Installing packages in a private Python environment…', flush=True)
            subprocess.run([sys.executable, '-I', '-m', 'venv', str(env)], check=True)
            subprocess.run([str(python), '-I', '-m', 'pip', '--disable-pip-version-check', 'install',
                            '--only-binary=:all:', '-q', '-r', str(app / 'requirements.txt')], check=True)
            print('[3/3] Testing the proxy, certificate and origin…', flush=True)
            subprocess.run([str(python), '-EsB', '-m', 'pr0tect', 'gateway-demo'],
                           stdout=subprocess.DEVNULL, cwd=app, timeout=60, check=True)
            run = release / 'run'
            run.write_text("""#!/usr/bin/env bash
set -eu
umask 077
dir="$(dirname "$(readlink -f "$0")")"
cd "$dir/app"
if [[ "${PR0TECT_SYSTEMD:-}" == 1 ]]; then
    exec "$dir/env/bin/python" -EsB -m pr0tect.managed
fi
exec "$dir/env/bin/python" -EsB -m pr0tect dashboard "$@"
""")
            run.chmod(0o700)
        except BaseException:
            shutil.rmtree(release)
            raise
    metadata = release / 'build.json'
    if not metadata.exists():
        with metadata.open('x') as out:
            json.dump(dict(revision=REVISION, package_sha256=EXPECTED), out)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        link = Path(tmp) / 'start'
        link.symlink_to(release / 'run')
        os.replace(link, launcher)


try:
    install()
except (OSError, subprocess.SubprocessError) as error:
    raise SystemExit('Installation stopped: ' + str(error)) from None
PY
    if [[ "${PR0TECT_INSTALL_ONLY:-}" == 1 ]]; then
        exit 0
    fi
    local args=()
    if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" && -z "${SSH_CONNECTION:-}" ]]; then
        args+=(--open)
    fi
    exec "$HOME/.local/share/pr0tect-demo/start" "${args[@]}"
)
pr0tect_install_demo
