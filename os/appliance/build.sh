#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/../dist
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix=${PREFIX:-}
grub=$prefix/usr/lib/grub
r=$work/root
iso=$work/iso
k=$(basename "${KERNEL:?}" | sed 's/^vmlinuz-//')
mkdir -p "$r"/{bin,modules,proc,sys,dev,lib64,boot,usr/bin,usr/lib/x86_64-linux-gnu,run,tmp} "$iso"/{boot,EFI/BOOT,licenses}
install -m755 init "$r/init"
cp "$prefix/usr/bin/busybox" "$r/bin/"
n=0
for name in virtio_blk failover net_failover virtio_net fat vfat nls_cp437 nls_ascii nls_utf8 \
  scsi_common scsi_mod libata libahci ahci nvme-auth nvme-core nvme sd_mod virtio_scsi \
  e1000 e1000e i2c-algo-bit dca igb igc mdio libphy mdio_devres xfrm_algo ixgbe libie i40e \
  realtek r8169 vmxnet3 hv_vmbus hv_netvsc usb-common usbcore xhci-hcd xhci-pci ehci-hcd ehci-pci hid usbhid hid-generic; do
  file=$(find "$prefix/usr/lib/modules/$k/kernel" -name "$name.ko.xz")
  xz -dc "$file" >"$r/modules/$(printf %02d "$n")-$name.ko"
  n=$((n+1))
done
cp -a "$r" "$work/installer"
for name in crc32c_generic libcrc32c nfnetlink nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_tables nft_ct nf_nat nft_chain_nat nft_masq nft_nat llc mrp stp garp 8021q; do
  file=$(find "$prefix/usr/lib/modules/$k/kernel" -name "$name.ko.xz")
  xz -dc "$file" >"$r/modules/z$(printf %02d "$n")-$name.ko"
  n=$((n+1))
done
cp "$prefix/usr/sbin/nft" "$r/usr/bin/"
cp "$prefix/usr/bin/ip" "$r/usr/bin/"
cp "$prefix/usr/sbin/dnsmasq" "$r/usr/bin/"
mkdir -p "$r/etc"
echo 'lan:x:65533:65533:LAN services:/:/bin/false' > "$r/etc/passwd"
echo 'lan:x:65533:' > "$r/etc/group"
cp lan.py uplink.py console.py control.py ui.py router.py dashboard.html "$r/"
cp ../preview.py "$r/"
cp "$prefix/usr/bin/"{openssl,python3.13} "$r/usr/bin/"
for lib in libdbus-1.so.3 libidn2.so.0 libnetfilter_conntrack.so.3 libnettle.so.8 libhogweed.so.6 libsystemd.so.0 libunistring.so.5 libnfnetlink.so.0 libc.so.6 libm.so.6 libz.so.1 libexpat.so.1 ld-linux-x86-64.so.2 libssl.so.3 libcrypto.so.3 libzstd.so.1 libbz2.so.1.0 liblzma.so.5 libffi.so.8 libnftables.so.1 libedit.so.2 libmnl.so.0 libnftnl.so.11 libxtables.so.12 libjansson.so.4 libgmp.so.10 libtinfo.so.6 libbsd.so.0 libmd.so.0 libselinux.so.1 libbpf.so.1 libelf.so.1 libcap.so.2 libpcre2-8.so.0; do
 cp -L "$prefix/usr/lib/x86_64-linux-gnu/$lib" "$r/usr/lib/x86_64-linux-gnu/"
done
ln -s ../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$r/lib64/"
while read -r p; do
 [[ $p == /usr/lib/python3.13/* && -f $prefix$p ]] || continue
 install -Dm644 "$prefix$p" "$r$p"
done < "${STDLIST:?supply list of minimal and stdlib package files}"
export OPENSSL_CONF=/dev/null
openssl pkey -in "${SIGNING_KEY:?external Ed25519 signing key}" -pubout -out "$r/trust.pem"
pack() { (cd "$1"; find . -print0 | sort -z | cpio -0 -o -H newc --owner=0:0 | gzip -1n > "$2"); }
efi() {
 grub-mkstandalone -d "$grub/x86_64-efi" -O x86_64-efi --locales="" --fonts="" \
   --install-modules="normal linux search search_fs_file iso9660 part_gpt part_msdos serial fat loadenv test" \
   --modules="fat part_msdos part_gpt iso9660 search search_fs_file linux normal serial loadenv test" \
   -o "$2" "boot/grub/grub.cfg=$1"
}
bundle() {
 echo "$1" > "$r/version"
 pack "$r" "$work/initrd"
 python3 - "$1" "$KERNEL" "$work/initrd" "$work/header" <<'PY'
import hashlib,struct,sys,pathlib
v,k,i,h=sys.argv[1:]
a,b=map(lambda x:pathlib.Path(x).read_bytes(),(k,i))
pathlib.Path(h).write_bytes(struct.pack('>8sQII32s',b'PR0TOS01',int(v),len(a),len(b),hashlib.sha256(a+b).digest()))
PY
 openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in "$work/header" -out "$work/sig"
 cat "$work/header" "$work/sig" "$KERNEL" "$work/initrd" >"$out/pr0tect-$1.p0u"
}
if [ -n "${UPDATE_VERSION:-}" ]; then bundle "$UPDATE_VERSION"; exit 0; fi
bundle 11
efi disk.cfg "$work/loader"
truncate -s 385M "$work/disk"
python3 - "$work/disk" "$work/env" <<'PY'
import struct,sys
with open(sys.argv[1],'r+b') as f:
 f.seek(446)
 f.write(struct.pack('<B3sB3sII',128,b'\xfe\xff\xff',239,b'\xfe\xff\xff',2048,384*2048))
 f.seek(510)
 f.write(b'\x55\xaa')
open(sys.argv[2],'wb').write(b'# GRUB Environment Block\nstable=A\ntrial=none\n'.ljust(1024,b'#'))
PY
img=$work/disk@@1048576
mformat -F -i "$img" ::
mmd -i "$img" ::/EFI ::/EFI/BOOT ::/A ::/B
mcopy -i "$img" "$work/loader" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$img" "$KERNEL" ::/A/linux
mcopy -i "$img" "$work/initrd" ::/A/initrd
mcopy -i "$img" "$work/env" ::/protect.env
sha256sum <"$work/disk" >"$work/installer/disk.sha"
gzip -1nc "$work/disk" >"$work/installer/disk.gz"
pack "$work/installer" "$iso/boot/install"
cp "$KERNEL" "$iso/boot/linux"
efi install.cfg "$iso/EFI/BOOT/BOOTX64.EFI"
truncate -s 8M "$work/efi.img"
mformat -i "$work/efi.img" ::
mcopy -si "$work/efi.img" "$iso/EFI" ::
for p in dnsmasq-base libdbus-1-3 libhogweed6t64 libidn2-0 libnetfilter-conntrack3 libnettle8t64 libnfnetlink0 libunistring5 libsystemd0 linux-image-"$k" busybox-static grub-common grub-efi-amd64-bin libc6 libexpat1 zlib1g python3.13-minimal libpython3.13-minimal libpython3.13-stdlib openssl libssl3t64 libzstd1 libbz2-1.0 liblzma5 libffi8 nftables libnftables1 libedit2 libmnl0 libnftnl11 libxtables12 libjansson4 libgmp10 libtinfo6 libbsd0 libmd0 iproute2 libbpf1 libelf1t64 libcap2 libselinux1 libpcre2-8-0; do
 cp -L "$prefix/usr/share/doc/$p/copyright" "$iso/licenses/$p.txt"
done
xorriso -as mkisofs -V PR0TECT_SETUP -o "$out/pr0tect-os-11.iso" -append_partition 2 0xef "$work/efi.img" -appended_part_as_gpt -e '--interval:appended_partition_2:all::' -no-emul-boot "$iso"
bundle 12
