#!/bin/bash
# Reply by interface-scoped broadcast to unconfigured clients. Never modify kernel ARP.
set -eu
src=$(realpath "${1:?source directory}")
out=$(realpath -m "${2:?output directory}")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$src"
sha256sum -c <<'SUM'
ae9e589ec50f1b5be302e7ebb8111ad734a11e2422a9cf61d08f7858ea2366ad  dhcp-helper_1.2.orig.tar.gz
47965133e7712a5cd11d2fb16abb80dbea25bd051b9df88a5d97500590299613  dhcp-helper_1.2-3.3.debian.tar.xz
SUM
tar xf dhcp-helper_1.2.orig.tar.gz -C "$work" --strip-components=1
tar xf dhcp-helper_1.2-3.3.debian.tar.xz -C "$work"
cd "$work"
python3 - <<'PY'
from pathlib import Path
p=Path('dhcp-helper.c')
s=p.read_text()
start=s.index('else if (ntohs(packet->flags)')
left=s.index('{',start)
right=s.index('}',left)+1
end=s.index('while (sendmsg',right)
s=s[:start]+'else\n        '+s[left:right]+'\n        '+s[end:]
if 'SIOCSARP' in s:
    raise SystemExit('Unexpected relay build')
p.write_text(s)
PY
make version=1.2-pr0tect17 CFLAGS='-O2 -fPIE -pie -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wl,-z,relro,-z,now'
install -m755 dhcp-helper "$out/dhcp-helper"
cp "$src"/dhcp-helper_1.2{.orig.tar.gz,-3.3.debian.tar.xz} "$out/"
