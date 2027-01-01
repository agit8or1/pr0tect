#!/usr/bin/env python3
"""Stage the pinned gateway hardware kit, preserving kernel dependency closure."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

SELECT = (
    'kernel/drivers/net/ethernet/', 'kernel/drivers/net/usb/',
    'kernel/drivers/net/phy/', 'kernel/drivers/net/mdio/',
    'kernel/drivers/scsi/', 'kernel/drivers/ata/', 'kernel/drivers/nvme/',
    'kernel/drivers/block/', 'kernel/drivers/virtio/', 'kernel/drivers/hv/',
    'kernel/drivers/usb/host/', 'kernel/drivers/usb/storage/',
    'kernel/drivers/hid/', 'kernel/drivers/char/virtio_console.',
    'kernel/fs/ext4/', 'kernel/fs/isofs/', 'kernel/drivers/cdrom/', 'kernel/net/xfrm/', 'kernel/net/ipv4/esp4.',
    'kernel/net/ipv4/ah4.', 'kernel/net/ipv4/xfrm4_tunnel.',
    'kernel/net/netfilter/nfnetlink_queue.', 'kernel/net/netfilter/nft_queue.',
    'kernel/crypto/gcm.', 'kernel/crypto/ghash-generic.', 'kernel/crypto/seqiv.', 'kernel/arch/x86/crypto/aesni-intel.',
    'kernel/drivers/net/tun.', 'kernel/drivers/net/wireguard/',
)
def select_modules(source):
    deps = {}
    for row in (source/'modules.dep').read_text().splitlines():
        module, requires = row.split(':', 1)
        deps[module] = requires.split()
    wanted = {p for p in deps if p.startswith(SELECT)}
    pending = list(wanted)
    while pending:
        for dep in deps[pending.pop()]:
            if dep not in wanted:
                wanted.add(dep)
                pending.append(dep)
    return wanted

def copy_file(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst, follow_symlinks=True)

def main(prefix, extra, root, version):
    prefix, extra, root = map(Path, (prefix, extra, root))
    source = prefix/'usr/lib/modules'/version
    target = root/'usr/lib/modules'/version
    selected = select_modules(source)
    for name in sorted(selected):
        copy_file(source/name, target/name)
    for name in ('modules.builtin','modules.builtin.modinfo','modules.order'):
        copy_file(source/name, target/name)
    # The initramfs is merged-usr; firmware and the dependency-aware loader
    # use conventional paths.
    (root/'lib').symlink_to('usr/lib', target_is_directory=True)
    subprocess.run([os.environ.get('DEPMOD','depmod'), '-b', str(root), version], check=True)
    shutil.copytree(extra/'root/usr/lib/firmware', root/'usr/lib/firmware', symlinks=True)
    copy_file(prefix/'usr/bin/kmod',root/'usr/bin/kmod')
    (root/'usr/bin/modprobe').symlink_to('kmod')
    lib='usr/lib/x86_64-linux-gnu/'
    for name in ('libkmod.so.2','libcrypto.so.3','libc.so.6','libz.so.1','libzstd.so.1','liblzma.so.5','ld-linux-x86-64.so.2'):
        copy_file(prefix/lib/name,root/lib/name)
    (root/'lib64').mkdir(exist_ok=True)
    (root/'lib64/ld-linux-x86-64.so.2').symlink_to('../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
    firmware = [p for p in (root/'usr/lib/firmware').rglob('*') if p.is_file()]
    (root/'hardware.json').write_text(json.dumps({'kernel':version,'modules':len(selected),
        'firmware_files':len(firmware)},sort_keys=True)+'\n')

if __name__=='__main__':
    main(*sys.argv[1:])
