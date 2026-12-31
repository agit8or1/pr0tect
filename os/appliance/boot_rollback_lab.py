"""Exercise one-shot A/B boot selection on a *copy* of the exact Build 31 or 32 disk.

The copied B slot is identical to A; no signing key is used or bypass added to
the appliance. This is a boot-state test, not an authenticated upgrade test.
Requires QEMU, mtools, pexpect and a blank output directory.
"""
import argparse
import hashlib
from pathlib import Path
import secrets
import shutil
import subprocess

import pexpect

EXPECTED = {31: 'a421d94b508fa5f9e13cd9beca34f877c7bf29a6cb3820195465eed5016ada67',
            32: 'e0a8962fadd25f39bfe900ac521717eb5ef053116b2aaa31d63fbf854001aee5'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disk', required=True, type=Path)
    parser.add_argument('--firmware-dir', required=True)
    parser.add_argument('--workdir', required=True, type=Path)
    parser.add_argument('--build', type=int, choices=tuple(EXPECTED), default=31)
    args = parser.parse_args()
    with args.disk.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != EXPECTED[args.build]:
            raise ValueError('Not the exact selected lab disk')
    args.workdir.mkdir(exist_ok=False)
    disk = args.workdir / 'disposable.raw'
    shutil.copyfile(args.disk, disk)
    with disk.open('r+b') as f:
        f.truncate(2*1024**3)
    volume = str(disk) + '@@1048576'

    def mcopy(source, dest):
        subprocess.run(['mcopy','-o','-i',volume,str(source),str(dest)],check=True,timeout=30)

    def bootenv(stable, trial):
        env = args.workdir / 'env'
        env.write_bytes(f'# GRUB Environment Block\nstable={stable}\ntrial={trial}\n'.encode().ljust(1024,b'#'))
        mcopy(env,'::/protect.env')

    def read_env():
        result=subprocess.check_output(['mtype','-i',volume,'::/protect.env'],timeout=5)
        return result.splitlines()[1:3]

    for item in ('linux','initrd'):
        file=args.workdir/item
        mcopy('::/A/'+item,file)
        mcopy(file,'::/B/'+item)
        file.unlink()

    password=secrets.token_urlsafe(24)
    opts=['-machine','pc,accel=tcg','-cpu','max','-m','2048','-smp','2',
          '-display','none','-serial','stdio','-monitor','none','-nic','none',
          '-drive',f'if=virtio,format=raw,file={disk}','-no-reboot','-L',args.firmware_dir]

    def boot(slot,stable,action,first=False):
        with pexpect.spawn('qemu-system-x86_64',opts,encoding='utf-8',codec_errors='replace',timeout=180) as guest:
            # No terminal log retained: a generated disposable password is entered below.
            guest.expect_exact('serial 115200')
            guest.send('\x1b[B\r')
            guest.expect_exact(f'build {args.build} | slot {slot} | stable {stable}')
            def send(prompt,value):
                guest.expect_exact(prompt)
                guest.sendline(value)
            if first:
                send('New password: ',password)
                send('Confirm password: ',password)
            send('pr0tect login: ','admin')
            send('Password: ',password)
            if slot!=stable:
                send('Decision: ',action)
                if action!='KEEP':
                    guest.expect(pexpect.EOF)
                    return
                guest.expect_exact('Boot committed')
            send('Select option: ','4')
            send('Press Enter to power off','')
            guest.expect(pexpect.EOF)

    bootenv('A','B')
    boot('B','A','REJECT',first=True)
    assert read_env()==[b'stable=A',b'trial=none']
    print('PASS rejected trial consumes one-shot flag',flush=True)
    boot('A','A','')
    assert read_env()==[b'stable=A',b'trial=none']
    print('PASS cold boot returns to stable A; original enrollment persists',flush=True)
    bootenv('A','B')
    boot('B','A','KEEP')
    assert read_env()==[b'stable=B',b'trial=none']
    print('PASS explicit KEEP commits B',flush=True)
    boot('B','B','')
    assert read_env()==[b'stable=B',b'trial=none']
    print('PASS cold boot preserves accepted B and enrolled password',flush=True)
    print('BOOT ROLLBACK LAB PASSED',flush=True)


if __name__=='__main__':
    main()
