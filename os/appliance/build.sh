#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/../dist
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix=${PREFIX:-}
extra=${EXPANDED_INPUTS:?verified expanded package directory}
media_version=47
[[ -f "$extra/packages.json" ]] || { echo 'Missing expanded package manifest'; exit 1; }
# Verify every additional package before staging its extracted bytes.
python3 - "$extra" <<'VERIFY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1])
for entry in json.loads((p/'packages.json').read_text()):
    if hashlib.sha256((p/(entry['name']+'.deb')).read_bytes()).hexdigest()!=entry['sha256']:
        raise SystemExit('Expanded package hash mismatch: '+entry['name'])
VERIFY
grub=$prefix/usr/lib/grub
r=$work/root
iso=$work/iso
k=$(basename "${KERNEL:?}" | sed 's/^vmlinuz-//')
# Only public OS files are staged here, under the private mktemp directory.
# Do not propagate the signing host's umask into the guest filesystem.
host_mask=$(umask)
umask 022
mkdir -p "$r"/{bin,modules,proc,sys,dev,lib64,boot,usr/bin,usr/lib/x86_64-linux-gnu,run,tmp} "$iso"/{boot,EFI/BOOT,licenses}
install -m755 init "$r/init"
install -m644 install-confirm.sh "$r/install-confirm.sh"
bb=${BUSYBOX_DIR:?run build-busybox.sh first}
cp "$bb/busybox" "$r/bin/"
mkdir -p "$iso/source"
cp "$bb"/busybox_*.tar.* "$bb/busybox.config" build-busybox.sh build-relay.sh "$bb"/dhcp-helper_*.tar.* "$iso/source/"
n=0
for name in virtio_blk failover net_failover virtio_net fat vfat nls_cp437 nls_ascii nls_utf8 \
  scsi_common scsi_mod libata libahci ahci nvme-auth nvme-core nvme sd_mod virtio_scsi \
  e1000 e1000e i2c-algo-bit dca igb igc mdio libphy mdio_devres xfrm_algo ixgbe libie i40e \
  realtek r8169 vmxnet3 hv_vmbus hv_netvsc usb-common usbcore xhci-hcd xhci-pci ehci-hcd ehci-pci hid usbhid hid-generic virtio_input; do
  file=$(find "$prefix/usr/lib/modules/$k/kernel" -name "$name.ko.xz")
  xz -dc "$file" >"$r/modules/$(printf %02d "$n")-$name.ko"
  n=$((n+1))
done
python3 stage-expanded.py "$prefix" "$extra" "$r" "$k"
install -m755 hardware-init.sh "$r/hardware-init.sh"
cp -a "$r" "$work/installer"
# Keep the bulk installation image outside the early boot RAM filesystem.
install -m755 installer-init "$work/installer/init"
install -m644 install-media.sh "$work/installer/install-media.sh"
${CC:-cc} -O2 -static -Wall -Wextra -Werror -o "$work/installer/bin/image-meter" image-meter.c
cp installer-init install-confirm.sh install-media.sh image-meter.c "$iso/source/"
mkdir -p "$r/data"
cp "$extra/packages.json" "$r/expanded-packages.json"
cp "$extra/packages.json" "$iso/expanded-packages.json"
cp stage-expanded.py hardware-init.sh storage.py threat.py build-threat-db.py "$iso/source/"
# Include packaged offline protocol signature rules; disabled until selected.
cp -a "$prefix/etc/suricata/rules" "$work/protocol-rules"
# A small read-only scanner keeps the safety scan responsive on emulated CPUs.
${CC:-cc} -O2 -static -Wall -Wextra -Werror -o "$work/installer/bin/disk-blank" disk-blank.c
cp disk-blank.c "$iso/source/"
for name in crc32c_generic libcrc32c nfnetlink nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_tables nft_ct nf_nat nft_chain_nat nft_masq nft_nat llc mrp stp garp 8021q nf_log_syslog nft_log nft_limit \
  udp_tunnel ip6_udp_tunnel libchacha libcurve25519-generic curve25519-x86_64 poly1305-x86_64 chacha-x86_64 libchacha20poly1305 wireguard; do
  file=$(find "$prefix/usr/lib/modules/$k/kernel" -name "$name.ko.xz")
  xz -dc "$file" >"$r/modules/z$(printf %02d "$n")-$name.ko"
  n=$((n+1))
done
cp "$prefix/usr/sbin/nft" "$r/usr/bin/"
cp "$prefix/usr/bin/ip" "$r/usr/bin/"
cp "$prefix/usr/sbin/unbound" "$bb/dhcp-helper" "$r/usr/bin/"
mkdir -p "$r/etc"
echo 'lan:x:65533:65533:LAN services:/:/bin/false' > "$r/etc/passwd"
echo 'lan:x:65533:' > "$r/etc/group"
cp "$prefix/usr/bin/"{wg,suricata} "$r/usr/bin/"
mkdir -p "$r/etc/suricata"
cp "$prefix/etc/suricata/"{classification.config,reference.config,threshold.config} "$r/etc/suricata/"
cp -a "$work/protocol-rules" "$r/etc/suricata/rules"
echo 'ids:x:65532:65532:Passive IDS:/:/bin/false' >> "$r/etc/passwd"
echo 'ids:x:65532:' >> "$r/etc/group"
install -m755 lease.py "$r/lease.py"
install -m755 wan-hook "$r/wan-hook"
install -m644 dashboard.html migration.js "$r/"
cp tunnels.py software guest_agent.py isolate.py edge.py sensor.py lan.py uplink.py incidents.py operators.py console.py control.py ui.py router.py storage.py feed.py threat.py "$r/"
cp "$prefix/usr/bin/"{openssl,python3.13} "$r/usr/bin/"
for lib in libcap-ng.so.0 libevent-2.1.so.7 libevent_core-2.1.so.7 libevent_pthreads-2.1.so.7 libfdt.so.1 libgcc_s.so.1 libhiredis.so.1.1.0 libhs.so.5 libpython3.13.so.1.0 libnghttp2.so.14 libprotobuf-c.so.1 libhwloc.so.15 libudev.so.1 libunwind.so.8 librte_argparse.so.26 liblz4.so.1 libmagic.so.1 libmaxminddb.so.0 libnet.so.9 libnetfilter_log.so.1 libnetfilter_queue.so.1 libnuma.so.1 libpcap.so.0.8 librte_bus_pci.so.26 librte_bus_vdev.so.26 librte_eal.so.26 librte_ethdev.so.26 librte_hash.so.26 librte_ip_frag.so.26 librte_kvargs.so.26 librte_log.so.26 librte_mbuf.so.26 librte_mempool.so.26 librte_meter.so.26 librte_net.so.26 librte_net_bond.so.26 librte_pci.so.26 librte_rcu.so.26 librte_ring.so.26 librte_sched.so.26 librte_telemetry.so.26 libstdc++.so.6 libxdp.so.1 libxxhash.so.0 libyaml-0.so.2 libdbus-1.so.3 libidn2.so.0 libnetfilter_conntrack.so.3 libnettle.so.8 libhogweed.so.6 libsystemd.so.0 libunistring.so.5 libnfnetlink.so.0 libc.so.6 libm.so.6 libz.so.1 libexpat.so.1 ld-linux-x86-64.so.2 libssl.so.3 libcrypto.so.3 libzstd.so.1 libbz2.so.1.0 liblzma.so.5 libffi.so.8 libnftables.so.1 libedit.so.2 libmnl.so.0 libnftnl.so.11 libxtables.so.12 libjansson.so.4 libgmp.so.10 libtinfo.so.6 libbsd.so.0 libmd.so.0 libselinux.so.1 libbpf.so.1 libelf.so.1 libcap.so.2 libpcre2-8.so.0; do
 cp -L "$prefix/usr/lib/x86_64-linux-gnu/$lib" "$r/usr/lib/x86_64-linux-gnu/"
done
# Offline tools and VPN engines
for name in ethtool conntrack openvpn swanctl e2fsck resize2fs; do
    cp "$extra/root/usr/sbin/$name" "$r/usr/bin/"
done
cp "$extra/root/usr/bin/tcpdump" "$r/usr/bin/"
cp "$prefix/usr/sbin/"{tc,bridge} "$r/usr/bin/"
cp -a "$extra/root/usr/lib/ipsec" "$r/usr/lib/"
cp -a "$extra/root/etc/strongswan.conf" "$extra/root/etc/strongswan.d" "$r/etc/"
mkdir -p "$r/etc/swanctl"
cp -a "$extra/root/etc/swanctl/." "$r/etc/swanctl/"
for lib in liblzo2.so.2 libpkcs11-helper.so.1 libnl-genl-3.so.200 libnl-3.so.200 libblkid.so.1 libcom_err.so.2 libe2p.so.2 libext2fs.so.2 libip4tc.so.2 libss.so.2 libuuid.so.1; do
    cp -L "$extra/root/usr/lib/x86_64-linux-gnu/$lib" "$r/usr/lib/x86_64-linux-gnu/"
done
cp -L "$prefix/usr/lib/x86_64-linux-gnu/libsqlite3.so.0" "$r/usr/lib/x86_64-linux-gnu/"
# Inventory includes every pinned expanded package, including build-only tools.
python3 - "$extra/packages.json" "$r/software" <<'INVENTORY'
import json,sys
with open(sys.argv[2],'a') as f:
    for p in json.load(open(sys.argv[1])):
        f.write(p['name']+' '+p['version']+' (expanded media)\n')
INVENTORY
for p in kmod libkmod2 libsqlite3-0; do
    cp -L "$prefix/usr/share/doc/$p/copyright" "$iso/licenses/$p.txt"
done
for p in "$extra/root/usr/share/doc/"*; do
    [ ! -f "$p/copyright" ] || cp -L "$p/copyright" "$iso/licenses/$(basename "$p").txt"
done
while read -r p; do
 [[ $p == /usr/lib/python3.13/* && -f $prefix$p ]] || continue
 install -Dm644 "$prefix$p" "$r$p"
done < "${STDLIST:?supply list of minimal and stdlib package files}"
# A full current-year NVD record store and a historical KEV snapshot.
# Never treat either source as signed executable policy.
test -s "$extra/threat.db" && test -s "$extra/threat.json"
python3 - "$extra" <<'DBVERIFY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1])
with (p/'threat.db').open('rb') as f:
    if hashlib.file_digest(f,'sha256').hexdigest()!=json.loads((p/'threat.json').read_text())['databaseSHA256']:
        raise SystemExit('Offline database digest mismatch')
DBVERIFY
install -m644 "$extra/threat.json" "$iso/threat.json"
umask "$host_mask"
export OPENSSL_CONF=/dev/null
openssl pkey -in "${SIGNING_KEY:?external Ed25519 signing key}" -pubout -out "$r/trust.pem"
case ${PROFILE:-lab} in lab|production) ;; *) exit 1 ;; esac
if [[ ${PROFILE:-lab} == lab ]]; then
 pin=$(openssl pkey -pubin -in "$r/trust.pem" -outform DER | sha256sum | cut -d" " -f1)
 [[ "$pin" == "${PROTECT_SIGNING_PIN:?pinned signing authority required}" ]] || exit 1
fi
if [[ ${PROFILE:-lab} == production ]]; then
 pin=$(openssl pkey -pubin -in "$r/trust.pem" -outform DER | sha256sum | cut -d" " -f1)
 [[ $pin != e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31 && $pin == "${PRODUCTION_PIN:?approved DER SHA256 required}" ]] || exit 1
fi
pack() { (cd "$1"; find . -print0 | sort -z | cpio -0 -o -H newc --owner=0:0 | gzip -1n > "$2"); }
efi() {
 grub-mkstandalone -d "$grub/x86_64-efi" -O x86_64-efi --locales="" --fonts="" \
   --install-modules="normal linux search search_fs_file iso9660 part_gpt part_msdos serial fat loadenv test echo" \
   --modules="fat part_msdos part_gpt iso9660 search search_fs_file linux normal serial loadenv test echo" \
   -o "$2" "boot/grub/grub.cfg=$1"
}
bios() {
 local format=$1 config=$2 output=$3
 local modules="biosdisk normal linux search search_fs_file iso9660 part_gpt part_msdos serial fat loadenv test echo"
 grub-mkstandalone -d "$grub/i386-pc" -O "$format" --locales="" --fonts="" \
   --install-modules="$modules" --modules="$modules" -o "$output" "boot/grub/grub.cfg=$config"
}
bundle() {
 echo "$1" > "$r/version"
 pack "$r" "$work/initrd"
 [[ $(( $(stat -c %s "$work/initrd") + $(stat -c %s "$KERNEL") + 120 )) -lt $((256*1024*1024)) ]] || { echo "Bundle exceeds validated update limit"; exit 1; }
 python3 - "$1" "$KERNEL" "$work/initrd" "$work/header" <<'PY'
import hashlib,struct,sys,pathlib
v,k,i,h=sys.argv[1:]
a,b=map(lambda x:pathlib.Path(x).read_bytes(),(k,i))
pathlib.Path(h).write_bytes(struct.pack('>8sQII32s',b'PR0TOS01',int(v),len(a),len(b),hashlib.sha256(a+b).digest()))
PY
 openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in "$work/header" -out "$work/sig"
 openssl pkeyutl -verify -pubin -inkey "$r/trust.pem" -rawin -in "$work/header" -sigfile "$work/sig"
 cat "$work/header" "$work/sig" "$KERNEL" "$work/initrd" >"$out/pr0tect-$1.p0u"
}
if [ -n "${UPDATE_VERSION:-}" ]; then bundle "$UPDATE_VERSION"; exit 0; fi
bundle "$media_version"
efi disk.cfg "$work/loader"
truncate -s 1281M "$work/disk"
python3 - "$work/disk" "$work/env" <<'PY'
import struct,sys
with open(sys.argv[1],'r+b') as f:
 f.seek(446)
 f.write(struct.pack('<B3sB3sII',128,b'\xfe\xff\xff',239,b'\xfe\xff\xff',2048,768*2048))
 f.write(struct.pack('<B3sB3sII',0,b'\xfe\xff\xff',131,b'\xfe\xff\xff',769*2048,512*2048))
 f.seek(510)
 f.write(b'\x55\xaa')
open(sys.argv[2],'wb').write(b'# GRUB Environment Block\nstable=A\ntrial=none\n'.ljust(1024,b'#'))
PY
img=$work/boot.fat
truncate -s 768M "$img"
mformat -F -i "$img" ::
mmd -i "$img" ::/EFI ::/EFI/BOOT ::/A ::/B
mcopy -i "$img" "$work/loader" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$img" "$KERNEL" ::/A/linux
mcopy -i "$img" "$work/initrd" ::/A/initrd
mcopy -i "$img" "$work/env" ::/protect.env
dd if="$img" of="$work/disk" bs=1M seek=1 conv=sparse,notrunc status=none
mkdir -p "$work/data-root/catalog"
# Seed the database directly on the data partition, not in RAM or both OS slots.
ln "$extra/threat.db" "$work/data-root/catalog/threat.db" || cp "$extra/threat.db" "$work/data-root/catalog/threat.db"
install -m644 "$extra/threat.json" "$work/data-root/catalog/threat.json"
truncate -s 512M "$work/data.ext4"
"${MKE2FS:-mke2fs}" -q -F -t ext4 -L PR0TECT_DATA -m 2 \
    -E lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0 -d "$work/data-root" "$work/data.ext4"
dd if="$work/data.ext4" of="$work/disk" bs=1M seek=769 conv=sparse,notrunc status=none
rm "$img" "$work/data.ext4"
bios i386-pc disk.cfg "$work/core.img"
python3 embed-bios.py "$work/disk" "$grub/i386-pc/boot.img" "$work/core.img"
sha256sum <"$work/disk" >"$work/installer/disk.sha"
gzip -1nc "$work/disk" >"$iso/boot/disk.gz"
sha256sum <"$iso/boot/disk.gz" >"$work/installer/disk-media.sha"
stat -c %s "$iso/boot/disk.gz" >"$work/installer/disk-media.bytes"
pack "$work/installer" "$iso/boot/install"
cp "$KERNEL" "$iso/boot/linux"
efi install.cfg "$iso/EFI/BOOT/BOOTX64.EFI"
bios i386-pc-eltorito install.cfg "$iso/boot/bios.img"
truncate -s 8M "$work/efi.img"
mformat -i "$work/efi.img" ::
mcopy -si "$work/efi.img" "$iso/EFI" ::
for p in libcap-ng0 libevent-2.1-7t64 libevent-core-2.1-7t64 libevent-pthreads-2.1-7t64 libfdt1 libgcc-s1 libhiredis1.1.0 libhwloc15 libvectorscan5 libunwind8 libudev1 librte-argparse26 liblz4-1 libmagic1t64 libmaxminddb0 libnet9 libnetfilter-log1 libnetfilter-queue1 libnuma1 libpcap0.8t64 librte-bus-pci26 librte-bus-vdev26 librte-eal26 librte-ethdev26 librte-hash26 librte-ip-frag26 librte-kvargs26 librte-log26 librte-mbuf26 librte-mempool26 librte-meter26 librte-net-bond26 librte-net26 librte-pci26 librte-rcu26 librte-ring26 librte-sched26 librte-telemetry26 libstdc++6 libxdp1 libxxhash0 libyaml-0-2 suricata wireguard-tools unbound dhcp-helper libpython3.13 libnghttp2-14 libprotobuf-c1 libdbus-1-3 libhogweed6t64 libidn2-0 libnetfilter-conntrack3 libnettle8t64 libnfnetlink0 libunistring5 libsystemd0 linux-image-"$k" busybox-static grub-common grub-pc-bin grub-efi-amd64-bin libc6 libexpat1 zlib1g python3.13-minimal libpython3.13-minimal libpython3.13-stdlib openssl libssl3t64 libzstd1 libbz2-1.0 liblzma5 libffi8 nftables libnftables1 libedit2 libmnl0 libnftnl11 libxtables12 libjansson4 libgmp10 libtinfo6 libbsd0 libmd0 iproute2 libbpf1 libelf1t64 libcap2 libselinux1 libpcre2-8-0; do
 cp -L "$prefix/usr/share/doc/$p/copyright" "$iso/licenses/$p.txt"
done
xorriso -as mkisofs -V PR0TECT_SETUP -o "$out/pr0tect-os-$media_version.iso" \
 -b boot/bios.img -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
 -eltorito-alt-boot -append_partition 2 0xef "$work/efi.img" -appended_part_as_gpt \
 -e '--interval:appended_partition_2:all::' -no-emul-boot "$iso"
