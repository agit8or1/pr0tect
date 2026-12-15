"""Identify the private QA build and verify detached release evidence without signing keys."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import subprocess

from pr0tect.coverage import fingerprint
from pr0tect.profile import Invalid, _unique
from pr0tect.release_trust import BUILD, REVIEW, check
from pr0tect.store import utcnow

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT/'docs/build-subject.json'


def subject(root=ROOT):
    """Use the same canonical file table as the private package verifier."""
    pin = (root/'scripts/lab_package.sh').read_text(encoding='utf-8')
    revision = re.search(r"^REVISION = '([0-9a-f]{40})'$", pin, re.M)
    expected = re.search(r"^EXPECTED = '([0-9a-f]{64})'$", pin, re.M)
    if not revision or not expected:
        raise Invalid('Missing private package pin.')
    tracked = subprocess.check_output(['git','ls-files','-z','--','pr0tect','examples','requirements.txt'],
                                      cwd=root).decode().rstrip('\0').split('\0')
    table = hashlib.sha256()
    hashes = {}
    for name in sorted(tracked):
        path = root/name
        if path.is_symlink() or not path.is_file():
            raise Invalid('Missing or linked package content.')
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        hashes[name] = sha
        table.update((name+'\0'+sha+'\n').encode())
    if table.hexdigest() != expected[1]:
        raise Invalid('The selected source no longer matches the tested private package.')
    dependencies = {}
    for line in (root/'requirements.txt').read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        package, version = line.split('==')
        dependencies[package] = version
    return dict(schema=BUILD, project='agit8or1/pr0tect', revision=revision[1],
                package_sha256=table.hexdigest(), requirements=dependencies, files=hashes)


def bounded_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        details = os.fstat(fd)
        if not stat.S_ISREG(details.st_mode) or not 0 < details.st_size <= limit:
            raise Invalid('Select a bounded regular evidence file.')
        data = stream.read(limit+1)
        if len(data) != details.st_size:
            raise Invalid('Evidence size changed during verification.')
        return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packet', type=Path)
    parser.add_argument('--findings', type=Path)
    parser.add_argument('--publisher-key')
    parser.add_argument('--reviewer-key')
    args = parser.parse_args()
    current = subject()
    if current != json.loads(RECORD.read_bytes(), object_pairs_hook=_unique):
        raise Invalid('The review inventory has changed.')
    if not any(vars(args).values()):
        print('Verified file table', current['package_sha256'], 'and review subject', fingerprint(current))
        return
    if not all(vars(args).values()):
        parser.error('Supply the review packet, findings and both independently pinned public keys.')
    result = check(json.loads(bounded_file(args.packet,4096), object_pairs_hook=_unique), current,
                   bounded_file(args.findings,16*1024*1024), publisher_key=args.publisher_key,
                   reviewer_key=args.reviewer_key,
                   now=utcnow())
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
