"""Check public update discovery and both package hashes without installing anything."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from pr0tect import software


def package(root, target):
    folder = root / target['revision']
    raw = software.download(software.ARCHIVE + target['revision'], 32 * 1024 * 1024)
    software.unpack(raw, target['revision'], folder / 'app')
    software.require(software.table(folder / 'app') == target['package_sha256'])
    (folder / 'build.json').write_text(json.dumps(target))
    return folder


def verify_installers(tip, target, read=None):
    """Read the installer chain as data only. Never run a downloaded script."""
    base = 'https://raw.githubusercontent.com/' + software.PROJECT + '/'
    if read is None:
        def read(rev, path):
            return software.download(base + rev + '/' + path, 256 * 1024)
    guide = read(tip, 'docs/TEST_INSTALL.md').decode()
    pins = re.findall(re.escape(base) + r'([0-9a-f]{40})/scripts/install-service\.sh [^\n]*?echo "([0-9a-f]{64})  ', guide)
    software.require(len(pins) == 2 and pins[0] == pins[1])
    revision, digest = pins[0]
    installer = read(revision, 'scripts/install-service.sh')
    software.require(hashlib.sha256(installer).hexdigest() == digest)
    link = re.search(re.escape(base) + r"([0-9a-f]{40})/scripts/lab_package\.sh [^\n]*\n(?:fi\n)?echo '([a-f0-9]{64})  ", installer.decode())
    software.require(link)
    revision, digest = link.groups()
    package_script = read(revision, 'scripts/lab_package.sh')
    software.require(hashlib.sha256(package_script).hexdigest() == digest)
    for name, field in [('REVISION', 'revision'), ('EXPECTED', 'package_sha256')]:
        software.require(re.findall(r"^" + name + r" = '([a-f0-9]+)'$", package_script.decode(), re.M) == [target[field]])


def version(raw):
    return json.loads(raw)['versions'][0]['version']


def verify_versions(previous, candidate):
    def order(value):
        match = re.fullmatch(r'([0-9]+)[.]([0-9]+)[.]([0-9]+)(?:-beta[.]([0-9]+))?', value or '')
        software.require(match)
        major, minor, patch, beta = match.groups()
        return int(major), int(minor), int(patch), beta is None, int(beta or 0)

    if order(candidate) <= order(previous):
        raise software.Invalid('The public version must increase before publication.')


def preflight(previous_tip, expected_tip):
    """Verify only committed files, before moving main. Requires full Git history."""
    from review_build import ROOT

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=ROOT)

    def read(rev, path):
        software.require(re.fullmatch('[0-9a-f]{40}', rev))
        git('merge-base', '--is-ancestor', rev, expected_tip)
        return git('show', rev + ':' + path)

    software.require(re.fullmatch('[0-9a-f]{40}', expected_tip))
    old, new = [software.identity(json.loads(read(tip, 'docs/build-subject.json')))
                for tip in (previous_tip, expected_tip)]
    software.require(old['package_sha256'] != new['package_sha256'])
    git('merge-base', '--is-ancestor', old['revision'], new['revision'])
    previous = version(read(old['revision'], 'pr0tect/releases.json'))
    candidate = version(read(new['revision'], 'pr0tect/releases.json'))
    verify_versions(previous, candidate)
    git('diff', '--exit-code', '--quiet', new['revision'], expected_tip,
        '--', 'pr0tect', 'requirements.txt', 'examples')
    verify_installers(expected_tip, new, read)
    print('Verified committed release', previous, '->', candidate, new['revision'])


def check(previous_tip, expected_tip):
    for revision in (previous_tip, expected_tip):
        software.require(re.fullmatch('[a-f0-9]{40}', revision))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        old = software.identity(json.loads(software.download(
            software.MANIFEST.format(previous_tip), 256 * 1024)))
        previous = package(root, old)
        updater = software.Software(previous)
        updater.browser = True
        updater.trust_path = root / 'release-trust.json'
        result = updater.check('check')
        software.require(result['state'] == 'review' and result['operation'] == 'install')
        target = software.identity(result)
        published = json.loads(software.download(software.MANIFEST.format(expected_tip), 256 * 1024))
        software.require(target == software.identity(published))
        verify_installers(expected_tip, target)
        candidate = package(root, target)
        verify_versions(software.version_of(previous), software.version_of(candidate))
        current = software.Software(candidate)
        current.trust_path = updater.trust_path
        software.require(current.check('check')['state'] == 'current')
        software.require(software.git_tip() == expected_tip)
        print(json.dumps(dict(previous=software.version_of(previous),
                              offered=software.version_of(candidate), **target,
                              channel=software.BRANCH, tip=expected_tip, recheck='current', installer_hashes='verified')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('previous_tip')
    parser.add_argument('expected_tip')
    parser.add_argument('--offline', action='store_true', help='Verify committed release before publishing')
    args = parser.parse_args()
    (preflight if args.offline else check)(args.previous_tip, args.expected_tip)
