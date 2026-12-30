"""Offline console supervisor. Only fixed, verified OS slots can be written."""
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

sys.path.insert(0, '/')
import ui

BOOT = Path('/boot')
ENV = BOOT / 'protect.env'
VERSION = int(Path('/version').read_text())
SLOT = re.search(r'\bslot=([AB])\b', Path('/proc/cmdline').read_text())[1]
os.environ['OPENSSL_CONF'] = '/dev/null'


def run(*args):
    subprocess.run(args, check=True, timeout=30)


@contextmanager
def writable():
    run('mount', '-o', 'remount,rw,nodev,nosuid,noexec', '/boot')
    try:
        yield
    finally:
        os.sync()
        run('mount', '-o', 'remount,ro,nodev,nosuid,noexec', '/boot')


def set_boot(stable, trial='none'):
    contents = f'# GRUB Environment Block\nstable={stable}\ntrial={trial}\n'.encode().ljust(1024, b'#')
    with ENV.open('r+b', buffering=0) as f:
        if f.write(contents) != 1024:
            raise OSError('boot record write failed')
        os.fsync(f.fileno())


def stage(data):
    magic, version, klen, ilen, digest = struct.unpack('>8sQII32s', data[:56])
    if (magic != b'PR0TOS01' or version <= VERSION or not klen or not ilen
            or len(data) != 120 + klen + ilen or hashlib.sha256(data[120:]).digest() != digest):
        raise ValueError('Invalid image or version')
    Path('/run/header').write_bytes(data[:56])
    Path('/run/signature').write_bytes(data[56:120])
    run('openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', '/trust.pem', '-rawin',
        '-in', '/run/header', '-sigfile', '/run/signature')
    target = 'B' if SLOT == 'A' else 'A'
    with writable():
        for filename, blob in [('linux', data[120:120+klen]), ('initrd', data[120+klen:])]:
            path = BOOT / target / filename
            path.write_bytes(blob)
            os.sync()
            if path.read_bytes() != blob:
                raise OSError('readback failed')
        set_boot(SLOT, target)


def receive(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(min(65536, size - len(buf)))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return buf


def firewall(nic=None, iface=None):
    # No untrusted free-form rule text. iface is an IPv4Interface.
    rules = ['add table inet protect', 'flush table inet protect']
    for chain in ('input', 'forward', 'output'):
        rules.append(f'add chain inet protect {chain} {{ type filter hook {chain} priority 0; policy drop; }}')
    if nic is not None:
        if not re.fullmatch(r'eth[0-9]+', nic):
            raise ValueError('Expected a VirtIO eth interface')
        rules.extend([
            f'add rule inet protect input iifname "{nic}" ip saddr {iface.network} '
            f'ip daddr {iface.ip} tcp dport 8443 ct state new,established counter accept',
            f'add rule inet protect output oifname "{nic}" ip saddr {iface.ip} '
            f'ip daddr {iface.network} tcp sport 8443 ct state established counter accept',
        ])
    subprocess.run(['nft', '-f', '-'], input='\n'.join(rules)+'\n', text=True,
                   check=True, timeout=10)


def maintain():
    names = [p.name for p in Path('/sys/class/net').iterdir() if p.name != 'lo']
    for name in names:
        print(name, Path('/sys/class/net', name, 'address').read_text().strip())
    nic = input('Management NIC on isolated LAN: ')
    if nic not in names:
        raise ValueError('Unknown NIC')
    iface = ipaddress.IPv4Interface(input('Private IPv4/prefix: '))
    if not any(iface.network.subnet_of(ipaddress.ip_network(net))
               for net in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']):
        raise ValueError('Private subnet required')
    ip = str(iface.ip)
    run('openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-noenc', '-subj', '/CN=pr0tect', '-days', '1', '-addext', 'subjectAltName=IP:' + ip,
        '-keyout', '/run/key', '-out', '/run/cert')
    run('openssl', 'x509', '-in', '/run/cert', '-noout', '-fingerprint', '-sha256')
    password = secrets.token_urlsafe(20)
    print('Verify fingerprint first. Maintenance expires in 10 minutes.')
    print('https://' + ip + ':8443/ admin', password, flush=True)
    parent, child = socket.socketpair()
    run('ip', 'addr', 'add', str(iface), 'dev', nic)
    ok = False
    pid = None
    try:
        firewall(nic, iface)
        run('ip', 'link', 'set', nic, 'up')
        pid = os.fork()
        if not pid:
            parent.close()
            try:
                ui.serve(ip, VERSION, SLOT, password, child)
            except Exception as exc:
                print(type(exc).__name__, str(exc)[:100], flush=True)
            os._exit(0)
        child.close()
        signal.alarm(620)
        parent.settimeout(610)
        size = int.from_bytes(receive(parent, 4), 'big')
        if size <= 120 or size > ui.LIMIT:
            raise ValueError('Oversize')
        data = receive(parent, size)
        signal.alarm(0)
        stage(data)
        ok = True
    finally:
        signal.alarm(0)
        if pid:
            try:
                parent.sendall(b'1' if ok else b'0')
                time.sleep(2)
            except OSError:
                pass
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        parent.close()
        run('ip', 'link', 'set', nic, 'down')
        firewall()
        run('ip', 'addr', 'flush', 'dev', nic)
        Path('/run/key').unlink(missing_ok=True)
    if ok:
        print('Trial staged. Restarting.', flush=True)
        run('reboot', '-f')


def expired(*args):
    raise TimeoutError


signal.signal(signal.SIGALRM, expired)
try:
    firewall()
except (OSError, subprocess.SubprocessError):
    print('Firewall unavailable. Networking remains off.', flush=True)
    if b'stable=' + SLOT.encode() + b'\n' not in ENV.read_bytes():
        run('reboot', '-f')
    sys.exit(1)
stable = re.search(rb'\nstable=([AB])\n', ENV.read_bytes())[1].decode()
print(f'pr0tect OS | lab build {VERSION} | slot {SLOT} | stable {stable}', flush=True)
if SLOT != stable:
    print('Trial boot. Confirm KEEP within 120 seconds or reboot to roll back.')
    signal.alarm(120)
    try:
        if input('Decision: ') == 'KEEP':
            signal.alarm(0)
            with writable():
                set_boot(SLOT)
            print('Boot committed')
        else:
            run('reboot', '-f')
    except (TimeoutError, EOFError):
        run('reboot', '-f')
    signal.alarm(0)
while True:
    action = input('1 Hardware   2 Rule preview   3 HTTPS update   4 Power off   5 Firewall status\n')
    try:
        if action == '5':
            run('nft', '-n', 'list', 'table', 'inet', 'protect')
        elif action == '1':
            run('ip', 'link')
        elif action == '2':
            run('python3.13', '-IB', '/preview.py')
        elif action == '3':
            maintain()
        elif action == '4':
            break
    except (OSError, EOFError, ValueError, subprocess.SubprocessError, struct.error) as exc:
        print('Maintenance ended:', exc)
