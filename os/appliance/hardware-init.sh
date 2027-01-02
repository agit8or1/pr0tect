#!/bin/busybox sh
# Load only hardware observed by the running kernel, before disabling modules.
# Never accept module arguments from the management interface.
loader=/usr/bin/modprobe
[ -x "$loader" ] || exit 0
probe() { "$loader" -- "$1" >/dev/null 2>&1; }
for dev in /sys/bus/pci/devices/*; do
    [ -r "$dev/class" ] && [ -r "$dev/modalias" ] || continue
    case "$(cat "$dev/class")" in
        0x01*|0x02*|0x0c03*) probe "$(cat "$dev/modalias")" || true ;;
    esac
done
# Some attached network and storage devices are not PCI functions themselves.
for m in virtio_console virtio_mmio ext4 nfnetlink_queue nft_queue tun; do
    probe "$m" || true
done
# IPsec dependencies must be loaded before init permanently disables modules.
# kmod can fail despite a packaged dependency index. Fall back only to the
# fixed, trusted on-image XFRM dependency closure; never accept operator input.
if [ -x /usr/bin/python3.13 ]; then
    /usr/bin/python3.13 -I - <<'P0_XFRM'
import lzma
import os
from pathlib import Path
import re
import subprocess
import tempfile

TARGETS = ('xfrm_user', 'xfrm_interface', 'ghash_generic', 'gcm',
           'seqiv', 'aesni_intel', 'esp4', 'ah4')

def module_name(path):
    return Path(path).name.split('.ko', 1)[0].replace('-', '_')

def dependency_order(root, targets):
    entries = {}
    for line in (root / 'modules.dep').read_text().splitlines():
        name, deps = line.split(':', 1)
        entries[name] = deps.split()
    by_name = {module_name(path): path for path in entries}
    order, done, active = [], set(), set()
    def visit(path):
        if path in done:
            return
        if path in active or path not in entries:
            raise ValueError('invalid module dependency index')
        if not re.fullmatch(r'kernel/[A-Za-z0-9_./+-]+\.ko(?:\.xz)?', path):
            raise ValueError('unexpected module path')
        resolved = (root / path).resolve()
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
            raise ValueError('module missing from packaged tree')
        active.add(path)
        for dep in entries[path]:
            visit(dep)
        active.remove(path)
        done.add(path)
        order.append(resolved)
    for target in targets:
        if target in by_name:
            visit(by_name[target])
    return order

def main():
    root = Path('/usr/lib/modules') / os.uname().release
    sysmod = Path('/sys/module')
    for name in TARGETS:
        if (sysmod / name).exists():
            continue
        try:
            subprocess.run(['/usr/bin/modprobe', '--', name], check=True,
                           stdin=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            print('IPsec module loader fallback:', name, flush=True)
    missing = [name for name in TARGETS if not (sysmod / name).exists()]
    if not missing:
        return
    # Index and every module are already shipped in the immutable initramfs.
    # A private temporary file avoids accepting compressed module inputs from
    # anywhere else; kernel signature policy remains in force.
    with tempfile.TemporaryDirectory(prefix='p0vpn-', dir='/run') as temp:
        for path in dependency_order(root, missing):
            name = module_name(path)
            if (sysmod / name).exists():
                continue
            target = Path(temp) / (name + '.ko')
            try:
                if path.suffix == '.xz':
                    with lzma.open(path, 'rb') as src, target.open('xb') as out:
                        size = 0
                        while block := src.read(65536):
                            size += len(block)
                            if size > 64 * 1024 * 1024:
                                raise ValueError('module exceeds decompression bound')
                            out.write(block)
                else:
                    target = path
                subprocess.run(['/bin/busybox', 'insmod', str(target)],
                               check=True, stdin=subprocess.DEVNULL, timeout=10)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                print('IPsec module unavailable:', name, type(exc).__name__, flush=True)
            finally:
                if target.parent == Path(temp):
                    target.unlink(missing_ok=True)

try:
    main()
except (OSError, ValueError, subprocess.SubprocessError) as exc:
    print('IPsec boot module inventory error:', type(exc).__name__, flush=True)
P0_XFRM
else
    for m in xfrm_user xfrm_interface ghash_generic gcm seqiv aesni_intel esp4 ah4; do
        probe "$m" || true
    done
fi
# Check capability rather than assuming the presence of a module means that
# rtnetlink registered it. The temporary interface is never assigned an IP,
# stays down and is removed immediately; no firewall rules are changed.
if [ -x /usr/bin/ip ]; then
    # The tunnel driver requires AF_INET6, but IPv6 addressing stays disabled.
    for flag in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
        [ -f "$flag" ] || continue
        echo 1 > "$flag" || exit 1
    done
    if [ -r /proc/net/if_inet6 ] && [ -z "$(cat /proc/net/if_inet6)" ] &&
       [ "$(cat /proc/sys/net/ipv6/conf/default/disable_ipv6)" = 1 ] &&
       [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 1 ]; then
        echo 'IPv6 interface addressing disabled'
    else
        echo 'IPv6 interface policy not verified'
        exit 1
    fi
    if /usr/bin/ip link add p0xfrmprobe type xfrm if_id 4294967294; then
        if /usr/bin/ip link del p0xfrmprobe; then
            echo 'IPsec XFRM boot capability verified'
        else
            echo 'IPsec XFRM probe cleanup failed'
        fi
    else
        echo 'IPsec XFRM boot capability unavailable'
    fi
fi
# USB probes are resolved only against the staged wired-NIC, HID and storage
# module set, not an unrestricted firmware or module download.
for dev in /sys/bus/usb/devices/*; do
    [ -r "$dev/modalias" ] || continue
    probe "$(cat "$dev/modalias")" || true
done
