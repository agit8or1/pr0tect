"""Read-only checks for a newly provisioned pr0tect guest, run as the service user."""
import argparse
import getpass
import hmac
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import ssl
import stat
import subprocess
import sys

CONFIG = Path('/etc/pr0tect')
HOME = Path('/var/lib/pr0tect')
PIN = Path('/usr/local/share/pr0tect/guest.json')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args):
    return subprocess.check_output(args, timeout=15, text=True, stderr=subprocess.DEVNULL).strip()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def package(home, pin):
    root = home / '.local/share/pr0tect-demo'
    link = root / 'start'
    run = link.resolve(strict=True)
    require(link.is_symlink() and run.name == 'run' and run.parent.parent == root,
            'Unexpected service launcher.')
    record = json.loads((run.parent / 'build.json').read_bytes())
    for name in ('revision', 'package_sha256'):
        require(record[name] == pin[name], 'Selected build differs from the provisioning media.')
    app = run.parent / 'app'
    require(app.is_dir() and not app.is_symlink(), 'Missing application directory.')
    table = hashlib.sha256()
    for path in sorted(app.rglob('*'), key=lambda p: p.relative_to(app).as_posix()):
        require(not path.is_symlink(), 'Linked application file.')
        if not path.is_dir():
            require(path.is_file(), 'Unexpected application file.')
            table.update((path.relative_to(app).as_posix()+'\0'+digest(path)+'\n').encode())
    require(table.hexdigest() == pin['package_sha256'], 'Application files differ from the pinned build.')


def https(address, cert, revision):
    context = ssl.create_default_context(cafile=str(cert))
    for path, expected in (('/', 200), ('/setup', 200), ('/api/state', 401)):
        conn = http.client.HTTPSConnection(address, 8787, context=context, timeout=8)
        try:
            conn.request('GET', path, headers={'Connection':'close'})
            reply = conn.getresponse()
            require(reply.status == expected, 'Unexpected sign-in, enrollment or API access result.')
            if path == '/':
                require(reply.getheader('X-Pr0tect-Gateway') == revision, 'Running revision mismatch.')
        finally:
            conn.close()


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), 'Duplicate listener field.')
    return data


def listener_state(folder, expected, proc=Path('/proc/net'), *, source=False, key=None):
    require(folder.is_dir() and not folder.is_symlink() and folder.stat().st_uid == os.geteuid(), 'Missing listener storage.')
    require(stat.S_IMODE(folder.stat().st_mode) == 0o700, 'Check listener directory permissions.')
    files = sorted(folder.glob('*.json'))
    require(len(files) == expected, 'Unexpected number of listener files.')
    if not files:
        return
    bound = set()
    for protocol in ('tcp', 'tcp6', 'udp', 'udp6'):
        socket_table = proc / protocol
        if protocol.endswith('6') and not socket_table.exists():
            continue
        for line in socket_table.read_text().splitlines()[1:]:
            fields = line.split()
            if protocol.startswith('udp') or fields[3] == '0A':
                bound.add((protocol[:3], int(fields[1].split(':')[-1], 16)))
    ports = set()
    records = []
    require(not source or key is not None, 'Supply a comparison key.')
    for path in files:
        mode = path.lstat()
        require(stat.S_ISREG(mode.st_mode) and stat.S_IMODE(mode.st_mode) == 0o600
                and mode.st_uid == os.geteuid() and mode.st_size < 524288,
                'Unsafe restored listener file.')
        doc = json.loads(path.read_bytes(), object_pairs_hook=unique)
        cfg = doc['config']
        require(type(doc['enabled']) is bool and (source or not doc['enabled']) and cfg['name'] == path.stem, 'Expected inactive restored services.')
        port = cfg['port']
        require(type(port) is int and 1024 <= port <= 65535 and port != 8787 and port not in ports,
                'Invalid or duplicate restored port.')
        ports.add(port)
        records.append(dict(doc, enabled=False))
        require(('tcp', port) not in bound and ('udp', port) not in bound, 'A restored port is already bound.')


    if key is not None:
        require(len(key) == 32, 'Expected a 32-byte comparison key.')
        payload = json.dumps(records, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        return hmac.digest(key, b'pr0tect-listeners-compare-v1\0' + payload, 'sha256').hex()


def compare(phase, count):
    require(os.geteuid() == pwd.getpwnam('pr0tect').pw_uid and sys.stdin.isatty(),
            'Use the private service console.')
    require(command('/usr/bin/systemctl', 'show', '-p', 'ActiveState', '--value', 'pr0tect.service')
            == 'inactive', 'Stop the service before comparing a transfer.')
    key = bytes.fromhex(getpass.getpass('One-time comparison key (64 hex characters): '))
    tag = listener_state(HOME / 'listeners', count, source=phase == 'source', key=key)
    if phase == 'source':
        return dict(source_tag=tag, listeners=count)
    expected = getpass.getpass('Source tag: ')
    require(hmac.compare_digest(tag, expected), 'Restored definitions differ.')
    return dict(definitions_match=True, inactive_listeners=count, production_approved=False)


def inspect(pin, phase, count):
    require(os.geteuid() == pwd.getpwnam('pr0tect').pw_uid, 'Run as the pr0tect service user.')
    require(command('/usr/bin/systemd-detect-virt') == pin['family'], 'Guest family mismatch.')
    if phase == 'reboot':
        require(digest(Path('/proc/sys/kernel/random/boot_id')) != pin['first_boot'],
                'The guest has not rebooted since provisioning.')
    for action, expected in [('is-enabled','enabled'), ('is-active','active')]:
        require(command('/usr/bin/systemctl', action, 'pr0tect.service') == expected,
                'Service is not enabled and active.')
    require(command('/usr/bin/systemctl','show','-p','User','--value','pr0tect.service') == 'pr0tect',
            'Unexpected service account.')
    package(HOME, pin)
    address = ipaddress.IPv4Address((CONFIG / 'address').read_text().strip())
    require(any(address in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),
            'Expected a private management address.')
    https(str(address), CONFIG / 'dashboard.crt', pin['revision'])
    listener_state(HOME / 'listeners', count)
    return dict(platform=pin['platform'], revision=pin['revision'], phase=phase, inactive_listeners=count,
                service='enabled and active', package_verified=True, https_verified=True,
                anonymous_state_denied=True, production_approved=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('fresh', 'reboot', 'restored', 'source', 'compare'))
    parser.add_argument('--count', type=int, default=0)
    args = parser.parse_args()
    if not (1 <= args.count <= 32 if args.phase in ('restored', 'source', 'compare') else args.count == 0):
        parser.error('Supply --count 1 through 32 for restored, source or compare only.')
    try:
        if args.phase in ('source', 'compare'):
            print(json.dumps(compare(args.phase, args.count), sort_keys=True))
            sys.exit(0)
        print(json.dumps(inspect(json.loads(PIN.read_bytes()), args.phase, args.count), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError, http.client.HTTPException):
        sys.exit('Guest verification failed. Check the selected phase, boot, service, build, TLS and listener state.')
