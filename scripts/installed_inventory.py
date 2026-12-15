"""Read-only Linux package comparison against a separately supplied review subject."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from email.parser import BytesHeaderParser


def require(condition):
    if not condition:
        raise ValueError('Invalid deployment layout or review subject')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def inventory(root, subject):
    revision = subject['revision']
    expected = subject['package_sha256']
    require(re.fullmatch('[a-f0-9]{40}', revision) and re.fullmatch('[a-f0-9]{64}', expected))
    link = root/'start'
    launch = link.resolve(strict=True)
    require(link.is_symlink() and launch.parent.parent == root and launch.name == 'run')
    release = launch.parent
    record = json.loads((release/'build.json').read_bytes(), object_pairs_hook=unique)
    app = release/'app'
    require(app.is_dir() and not app.is_symlink())
    table = hashlib.sha256()
    for path in sorted(app.rglob('*'), key=lambda p: p.relative_to(app).as_posix()):
        require(not path.is_symlink())
        if path.is_dir():
            continue
        require(path.is_file())
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        table.update((path.relative_to(app).as_posix()+'\0'+digest+'\n').encode())
    env = (release/'env').resolve(strict=True)
    require(env.parent.parent == root and env.name == 'env')
    (packages,) = (env/'lib').glob('python3.*/site-packages')
    require(packages.resolve() == packages)
    installed = {}
    for folder in sorted(packages.glob('*.dist-info')):
        path = folder/'METADATA'
        require(not folder.is_symlink() and not path.is_symlink() and path.is_file())
        with path.open('rb') as stream:
            meta = BytesHeaderParser().parsebytes(stream.read(65536))
        name = re.sub('[-_.]+', '-', meta['Name'].lower())
        version = meta['Version']
        require(name not in installed and re.fullmatch('[a-z0-9-]{1,100}', name)
                and re.fullmatch('[A-Za-z0-9_.+!-]{1,100}', version))
        installed[name] = version
    pins = subject['requirements']
    require(isinstance(pins, dict) and pins)
    mismatch = sorted(k for k, v in pins.items() if installed.get(k) != v)
    require(link.resolve(strict=True) == launch)
    return dict(expected_revision=revision, package_matches=record['revision'] == revision
                and record['package_sha256'] == expected == table.hexdigest(),
                python_packages=installed, missing_or_changed=mismatch,
                outside_direct_pins=sorted(installed.keys() - pins.keys()), deployment_authorized=False)


def host_packages():
    result = {}
    for alternatives in (('libmodsecurity3t64', 'libmodsecurity3'), ('modsecurity-crs',), ('certbot',)):
        for package in alternatives:
            probe = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${Status} ${Version}', package],
                                   capture_output=True, text=True, timeout=5)
            status, _, version = probe.stdout.rpartition(' ')
            if not probe.returncode and status == 'install ok installed' and version:
                result[package] = version
                break
        else:
            result[alternatives[-1]] = None
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('subject', help='JSON review subject from the matching checkout')
    args = parser.parse_args()
    try:
        result = inventory(Path('/var/lib/pr0tect/.local/share/pr0tect-demo'),
                           json.loads(args.subject, object_pairs_hook=unique))
        result['host_packages'] = host_packages()
    except (OSError, ValueError, AttributeError, TypeError, KeyError, subprocess.SubprocessError, RuntimeError):
        sys.exit('Could not verify the selected deployment and dependency metadata.')
    print(json.dumps(result, sort_keys=True, indent=2))
    sys.exit(0 if result['package_matches'] and not result['missing_or_changed']
             and all(result['host_packages'].values()) else 1)
