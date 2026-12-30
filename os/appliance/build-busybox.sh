#!/bin/bash
# Build a patched static runtime from the signed Debian trixie source archives.
set -eu
src=$(realpath "${1:?source archive directory}")
out=$(realpath -m "${2:?output directory}")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$src"
sha256sum -c <<'SUM'
3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4  busybox_1.37.0.orig.tar.bz2
10b2cd64b41c26ae134e1cd6135b68575bbe79356c20985f35e32f32a1746c34  busybox_1.37.0-6.debian.tar.xz
SUM
tar xf busybox_1.37.0.orig.tar.bz2 -C "$work" --strip-components=1
tar xf busybox_1.37.0-6.debian.tar.xz -C "$work"
cd "$work"
while read -r name rest; do
  [[ -z "$name" || "$name" == \#* ]] || patch -s -p1 <"debian/patches/$name"
done <debian/patches/series
python3 - <<'PY'
from pathlib import Path
p=Path('networking/udhcp/dhcpc.c')
s=p.read_text()
marker='bytes = ntohs(packet.ip.tot_len);'
if s.count(marker)!=1:
    raise SystemExit('Unexpected DHCP source')
# CVE-2026-88833. Recheck the declared length before subtraction or copying.
p.write_text(s.replace(marker,marker+"""
    if (bytes < (int)(sizeof(packet.ip) + sizeof(packet.udp)))
        return -2;
"""))
PY
sed -E 's/^CONFIG_(HTTPD|WGET|UDHCPC6|TELNET|TELNETD|TFTPD|TFTP|NC|FTPGET|FTPPUT|DNSD|INETD|TCPSVD|UDPSVD|TRACEROUTE6)=y/# CONFIG_\1 is not set/' debian/config/pkg/static >.config
export KCONFIG_NOTIMESTAMP=1 SOURCE_DATE_EPOCH=1798588800
yes '' | make -s oldconfig >/dev/null
make -s -j2 busybox
for a in udhcpc udhcpd sh insmod ip cmp sha256sum;do ./busybox --list |grep -qx "$a";done
install -m755 busybox "$out/busybox"
cp .config "$out/busybox.config"
cp "$src"/busybox_1.37.0{.orig.tar.bz2,-6.debian.tar.xz} "$out/"
