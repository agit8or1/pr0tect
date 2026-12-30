"""Isolated end-to-end installation and maintenance test. Requires QEMU and pexpect."""
import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import tempfile
import secrets

import pexpect

DIST = Path(__file__).resolve().parents[1] / 'dist'
BUILD = 25
UPDATE = 26
IP = '10.0.2.15'
PORT = int(os.environ.get('LAB_PORT', '18443'))
FIRMWARE = os.environ.get('OVMF', '/usr/share/OVMF/OVMF_CODE_4M.fd')


@contextmanager
def boot(disk, install=False, firmware=None):
    firmware = firmware or os.environ.get("LAB_FIRMWARE", "uefi")
    if firmware not in ("uefi", "bios"):
        raise ValueError("LAB_FIRMWARE must be uefi or bios")
    opts = ['-machine', 'q35,accel=tcg', '-m', '1536', '-display', 'none',
            '-serial', 'stdio', '-no-reboot', '-netdev',
            f'user,id=m,restrict=on,hostfwd=tcp:127.0.0.1:{PORT}-{IP}:8443',
            '-device', 'virtio-net-pci,romfile=,netdev=m',
            '-drive', 'if=virtio,format=raw,file=' + str(disk)]
    if firmware == 'uefi':
        opts += ['-drive', 'if=pflash,format=raw,readonly=on,file=' + FIRMWARE]
    if install:
        opts += ['-cdrom', str(DIST / f'pr0tect-os-{BUILD}.iso'), '-boot', 'd']
    if os.environ.get('QEMU_DATA'):
        opts += ['-L', os.environ['QEMU_DATA']]
    with pexpect.spawn('qemu-system-x86_64', opts, timeout=360) as vm:
        # The graphical console is the default. A headless serial test must
        # explicitly select the serial entry in GRUB.
        vm.expect_exact('serial 115200')
        vm.send('\x1b[B\r')
        yield vm
        vm.expect(pexpect.EOF)


def upload(vm, bundle, expected, first=False):
    vm.expect_exact('Select option: ')
    vm.sendline('3')
    vm.expect_exact('isolated LAN: ')
    vm.sendline('eth0')
    vm.expect_exact('prefix: ')
    vm.sendline(IP + '/24')
    vm.expect(rb'Fingerprint=([A-F0-9:]{95})')
    fp = vm.match[1].decode().replace(':', '').lower()
    vm.expect(rb'admin ([a-zA-Z0-9_-]{27})')
    auth = 'Basic ' + base64.b64encode(b'admin:' + vm.match[1]).decode()


    def call(method, path, status, data=None, **headers):
        # Pin to the ephemeral certificate read from our private VM console.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        c = http.client.HTTPSConnection('127.0.0.1', PORT, context=context, timeout=160)
        c.connect()
        if hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != fp:
            raise RuntimeError('Wrong certificate')
        c.request(method, path, data, {'Host': IP + ':8443', 'Authorization': auth, **headers})
        result = c.getresponse()
        body = result.read()
        c.close()
        if result.status != status:
            raise RuntimeError(f'Unexpected HTTP {result.status}')
        return body

    call('GET', '/', 401, Authorization='Basic invalid')
    page = call('GET', '/', 200)
    # Exercise the unprivileged UI and its separately packaged migration script.
    if not all(marker in page for marker in (b'id=healthGrid', b'id=adapterInventory', b'id=theme', b'function translateBackup(')):
        raise RuntimeError('Incomplete management dashboard')
    token = re.search(rb'nonce="(.*?)"', page)[1].decode()
    def api(op, config=None):
        response = call('POST', '/api', 200, json.dumps(dict(op=op, config=config)).encode(),
                        **{'X-Token': token, 'Origin': 'https://' + IP + ':8443'})
        return json.loads(response)

    state = api('state')
    if state.get('operator') != 'admin' or not state['incidents']['history']:
        raise RuntimeError('Missing operator state')
    if first:
        state = api('preferences', dict(before=state['preferences'],
                                       value=dict(state['preferences'], name='VM check')))
    if state['preferences']['name'] != 'VM check':
        raise RuntimeError('Failed to update appliance identity')
    if 'error' not in api('account', dict(before=state['accounts'], name='admin', action='disable')):
        raise RuntimeError('Owner account was not protected')
    print('Authenticated settings and owner protection verified', flush=True)
    call('POST', '/install', 403, b'no-token')
    call('POST', '/install', expected, bundle,
         **{'X-Token': token, 'Origin': 'https://' + IP + ':8443'})


def login(vm, password, first=False):
    if first:
        vm.expect_exact('New password: ')
        vm.sendline(password)
        vm.expect_exact('Confirm password: ')
        vm.sendline(password)
        vm.expect_exact('Password saved.')
        vm.expect_exact('pr0tect login: ')
        vm.sendline('admin')
        vm.expect_exact('Password: ')
        vm.sendline('invalid')
        vm.expect_exact('Login failed.')
    vm.expect_exact('pr0tect login: ')
    vm.sendline('admin')
    vm.expect_exact('Password: ')
    vm.sendline(password)


def test(disk):
    password = secrets.token_urlsafe(24)
    with disk.open('xb') as f:
        f.truncate(1024**3)
    with boot(disk, True) as vm:
        vm.expect_exact('Proceed with installation? [y/N]: ')
        vm.sendline('y')
        vm.expect_exact('Installation verified')
        vm.sendline('')
    print('Offline installation verified', flush=True)
    update = (DIST / f'pr0tect-{UPDATE}.p0u').read_bytes()
    with boot(disk) as vm:
        vm.expect_exact(f'build {BUILD} | slot A | stable A')
        login(vm, password, first=True)
        upload(vm, update[:56] + bytes(64) + update[120:], 400, first=True)
        print('Dashboard and forged update rejection verified', flush=True)
        login(vm, password)
        upload(vm, update, 200)
    with boot(disk) as vm:
        vm.expect_exact(f'build {UPDATE} | slot B | stable A')
        login(vm, password)
        vm.expect_exact('Decision:')
        vm.sendline('NO')
    with boot(disk) as vm:
        vm.expect_exact(f'build {BUILD} | slot A | stable A')
        print('Rollback verified', flush=True)
        login(vm, password)
        upload(vm, update, 200)
    with boot(disk) as vm:
        login(vm, password)
        vm.expect_exact('Decision:')
        vm.sendline('KEEP')
        vm.expect_exact('Boot committed')
        shutdown(vm)
    with boot(disk) as vm:
        vm.expect_exact(f'build {UPDATE} | slot B | stable B')
        login(vm, password)
        upload(vm, update, 400)
        login(vm, password)
        shutdown(vm)
    print('Commit and replay refusal verified')


def shutdown(vm):
    vm.expect_exact('Select option: ')
    vm.sendline('4')
    vm.expect_exact('Press Enter')
    vm.sendline('')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        test(Path(folder) / 'lab.raw')
