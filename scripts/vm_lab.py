"""Run one side of a disposable two-guest pr0tect install and recovery rehearsal."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from unittest.mock import patch

from pr0tect.profile import Invalid, _unique
from restore_lab import RestoreLab
from review_build import ROOT, bounded_file, subject

# Guest observations cannot identify the host management plane or prove a clean image.
FAMILIES = {'proxmox': 'kvm', 'hyper-v': 'microsoft', 'vmware': 'vmware'}


def guest(platform):
    observed = subprocess.check_output(['systemd-detect-virt'], text=True).strip()
    if observed != FAMILIES[platform]:
        raise Invalid('Unexpected VM family. Check the hypervisor and exclude containers.')
    machine = Path('/etc/machine-id').read_text().strip()
    if not re.fullmatch('[a-f0-9]{32}', machine) or machine == '0' * 32:
        raise Invalid('Missing initialized guest identity.')
    return machine


def tag(machine, nonce):
    return hashlib.sha256(('pr0tect-lab/' + nonce + '/' + machine).encode()).hexdigest()


def exercise(operation, env):
    case = RestoreLab()
    with patch.dict(os.environ, env):
        try:
            case.setUp()
            getattr(case, operation)()
        finally:
            case.doCleanups()


def create(platform, machine, build, path):
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / 'fixture'
        exercise('create', {'GITHUB_OUTPUT': str(output)})
        fields = dict(line.split('=', 1) for line in output.read_text().splitlines())
    nonce = secrets.token_hex(16)
    packet = dict(schema='pr0tect-guest-v1', platform=platform, build=build,
                  nonce=nonce, source=tag(machine, nonce), fixture=fields)
    raw = json.dumps(packet, sort_keys=True).encode()
    with path.open('xb') as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def restore(platform, machine, build, path, digest):
    raw = bounded_file(path, 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise Invalid('Transfer digest mismatch.')
    packet = json.loads(raw, object_pairs_hook=_unique)
    if (packet['schema'] != 'pr0tect-guest-v1' or packet['platform'] != platform
            or packet['build'] != build):
        raise Invalid('Wrong platform or application build.')
    if packet['source'] == tag(machine, packet['nonce']):
        raise Invalid('Use a different guest with a fresh machine ID.')
    fields = packet['fixture']
    exercise('restore', dict(PUBLIC_TEST_ROOT=fields['anchor'],
                             PUBLIC_TEST_AUTHORITY=fields['authority'],
                             SYNTHETIC_BACKUP=fields['synthetic']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=FAMILIES)
    parser.add_argument('operation', choices=['create', 'restore'])
    parser.add_argument('path', type=Path)
    parser.add_argument('--sha256')
    args = parser.parse_args()
    if (args.operation == 'restore') != bool(args.sha256):
        parser.error('Supply --sha256 only for restore, using the source console value.')
    if os.geteuid() == 0:
        parser.error('Run as an ordinary lab user.')
    machine = guest(args.platform)
    build = subject()['package_sha256']
    env = os.environ.copy()
    env.pop('PR0TECT_DEMO_ARCHIVE', None)
    subprocess.run([sys.executable, 'scripts/check_demo_install.py'],
                   cwd=ROOT, env=env, timeout=600, check=True)
    print('Guest install and restart passed', args.platform, build, flush=True)
    if args.operation == 'create':
        print('Transfer SHA-256', create(args.platform, machine, build, args.path))
    else:
        restore(args.platform, machine, build, args.path, args.sha256)
    print('Synthetic guest check only. Host provisioning requires separate evidence.')


if __name__ == '__main__':
    main()
