#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$(realpath "$0")")
grub=/usr/lib/grub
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

test -f disk.raw && test ! -L disk.raw
test "$(stat -c %s disk.raw)" = 1343225856
test "$(grep -c 'ipv6.disable_ipv6=1' "$src/disk.cfg")" = 4
efi "$src/disk.cfg" loader46
bios i386-pc "$src/disk.cfg" core46.img
python3 - <<'PY'
from pathlib import Path
import stat
with Path('disk.raw').open('r+b') as f:
    assert stat.S_ISREG(Path('disk.raw').stat().st_mode)
    mbr=f.read(512)
    assert mbr[510:]==b'\x55\xaa'
    f.seek(0)
    f.write(bytes(446)+mbr[446:]+bytes(1048576-512))
PY
python3 "$src/embed-bios.py" disk.raw "$grub/i386-pc/boot.img" core46.img
mcopy -o -i disk.raw@@1048576 loader46 ::/EFI/BOOT/BOOTX64.EFI
mcopy -i disk.raw@@1048576 ::/EFI/BOOT/BOOTX64.EFI loader-readback
cmp loader46 loader-readback
