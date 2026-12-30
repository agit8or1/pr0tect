#!/bin/bash
# Run unprivileged in a clean Debian 13 amd64 builder.
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/dist
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix=${PREFIX:-}
grub=$prefix/usr/lib/grub
root=$work/root
iso=$work/iso
mkdir -p "$root"/{bin,proc,sys,dev,lib64,usr/bin,usr/lib/x86_64-linux-gnu} "$iso/boot"
install -m755 init "$root/init"
cp preview.py "$root/"
cp "$prefix/usr/bin/busybox" "$root/bin/"
cp "$prefix/usr/bin/python3.13" "$root/usr/bin/"
for lib in libc.so.6 libm.so.6 libz.so.1 libexpat.so.1 ld-linux-x86-64.so.2; do
    cp -L "$prefix/usr/lib/x86_64-linux-gnu/$lib" "$root/usr/lib/x86_64-linux-gnu/"
done
ln -s ../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$root/lib64/"
while read -r p; do
    [[ $p == /usr/lib/python3.13/* && -f $prefix$p ]] || continue
    install -Dm644 "$prefix$p" "$root$p"
done < <(cat "${PY_LIST:-/var/lib/dpkg/info/libpython3.13-minimal:amd64.list}")
cp "${KERNEL:?provide KERNEL path}" "$iso/boot/linux"
(cd "$root"; find . -print0 | sort -z | cpio -0 -o -H newc --owner=0:0 | gzip -n >"$iso/boot/initrd")
cat >"$work/boot.cfg" <<'CFG'
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
search --no-floppy --file --set=root /boot/pr0tect-live
set timeout=4
menuentry 'pr0tect OS - RAM preview (local console)' {
 linux /boot/linux quiet console=ttyS0,115200 console=tty0
 initrd /boot/initrd
}
menuentry 'pr0tect OS - RAM preview (serial 115200)' {
 linux /boot/linux quiet console=tty0 console=ttyS0,115200
 initrd /boot/initrd
}
CFG
touch "$iso/boot/pr0tect-live"
mkdir -p "$iso/licenses"
for package in linux-image-"$(basename "$KERNEL" | sed s/^vmlinuz-//)" busybox-static grub-common grub-pc-bin grub-efi-amd64-bin libc6 libexpat1 zlib1g python3.13-minimal libpython3.13-minimal; do
    cp -L "$prefix/usr/share/doc/$package/copyright" "$iso/licenses/$package.txt"
done
for arch in i386-pc x86_64-efi; do
    extra=""; if [[ $arch == i386-pc ]]; then extra=biosdisk; fi
    grub-mkstandalone -d "$grub/$arch" -O "$arch" --locales="" --fonts="" \
      --install-modules="normal linux search search_fs_file iso9660 part_gpt part_msdos serial ${extra}" \
      --modules="${extra} iso9660 search search_fs_file linux normal serial" -o "$work/$arch" "boot/grub/grub.cfg=$work/boot.cfg"
done
cat "$grub/i386-pc/cdboot.img" "$work/i386-pc" >"$iso/boot/bios.img"
truncate -s 8M "$work/efi.img"
mformat -i "$work/efi.img" ::
mmd -i "$work/efi.img" ::/EFI ::/EFI/BOOT
mcopy -i "$work/efi.img" "$work/x86_64-efi" ::/EFI/BOOT/BOOTX64.EFI
mkdir -p "$iso/EFI/BOOT"
cp "$work/x86_64-efi" "$iso/EFI/BOOT/BOOTX64.EFI"
xorriso -as mkisofs -V PR0TECT_LAB -o "$work/lab.iso" --grub2-mbr "$grub/i386-pc/boot_hybrid.img" \
 -partition_offset 16 -b boot/bios.img -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
 -append_partition 2 0xef "$work/efi.img" -appended_part_as_gpt -eltorito-alt-boot \
 -e '--interval:appended_partition_2:all::' -no-emul-boot "$iso"
mv "$work/lab.iso" "$out/pr0tect-lab-amd64.iso"
(cd "$out"; sha256sum pr0tect-lab-amd64.iso > SHA256SUMS)
