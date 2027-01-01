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

REVISION = '172e1e8fadfe4d3fa7ab5aa959b4a9f3422a005b'
EXPECTED = '5d63f4be9c13683f5ab760cf0918d6f50fc7cf1eed6d100e49a8e23fca6ded45'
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
    print('pr0tect  ·  local HTTPS demo  ·  ' + REVISION[:10], flush=True)
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SystemExit('The demo needs a private directory owned by the current user.')
    launcher = ROOT / 'start'
