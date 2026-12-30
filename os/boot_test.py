"""Boot the lab CD without network or a writable guest disk."""
import os
from pathlib import Path
import pexpect

share = Path(os.getenv('PREFIX', '') + '/usr/share')
for mode in ('bios', 'efi'):
    firmware = ['-bios', str(share / 'seabios/bios-256k.bin')] if mode == 'bios' else [
        '-drive', f'if=pflash,format=raw,readonly=on,file={share}/OVMF/OVMF_CODE_4M.fd']
    args = ['-machine', 'q35,accel=tcg', '-m', '512', '-nic', 'none', '-display',
            'none', '-serial', 'stdio', '-no-reboot', '-cdrom',
            str(Path(__file__).parent / 'dist/pr0tect-lab-amd64.iso')]
    if os.getenv('QEMU_DATA'):
        args += ['-L', os.environ['QEMU_DATA']]
    with pexpect.spawn('qemu-system-x86_64', args + firmware, timeout=90) as vm:
        vm.expect_exact('serial 115200')
        vm.send(b'\x1b[B')
        vm.expect_exact('*pr0tect OS - RAM preview (serial')
        vm.send(b'\r')
        vm.expect_exact('PR0TECT_PREVIEW_OK')
        vm.expect_exact('4 Power off')
        vm.send(b'3\r')
        vm.expect(rb'\r*\n0\r*\n0\r*\n')
        vm.expect_exact('4 Power off')
        vm.send(b'4\r')
        vm.expect(pexpect.EOF)
    print(mode, 'boot, demo, forwarding disabled and shutdown passed', flush=True)
