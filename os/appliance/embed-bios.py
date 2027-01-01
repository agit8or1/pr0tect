#!/usr/bin/env python3
"""Embed GRUB's contiguous i386-pc core in our generated MBR image.

The pinned GRUB mkstandalone emits boot.img pointing at LBA 1 and a
diskboot blocklist pointing at LBA 2. We accept only that layout; no host
block devices, blocklist fallback, or filesystem geometry detection.
"""
import os
import stat
import struct
import sys
from pathlib import Path

SECTOR = 512
PARTITION_OFFSET = 446
FIRST_PARTITION = 2048

def embed(image, boot_file, core_file):
    boot = bytearray(Path(boot_file).read_bytes())
    core = Path(core_file).read_bytes()
    sectors = (len(core) + SECTOR - 1) // SECTOR
    if (len(boot) != SECTOR or boot[510:] != b'\x55\xaa'
            or struct.unpack_from('<Q', boot, 0x5c)[0] != 1
            or sectors < 2 or 1 + sectors > FIRST_PARTITION
            or struct.unpack_from('<QHH', core, 500) != (2, sectors - 1, 0x820)
            or core[488:500] != b'\0' * 12):
        raise ValueError('Unexpected GRUB BIOS embedding layout')
    # Only the build-generated regular image may be written. Preserve its
    # partition table, including the EFI System Partition, byte-for-byte.
    with open(image, 'r+b', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW)) as disk:
        info = os.fstat(disk.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != 1281 * 1024 * 1024:
            raise ValueError('Expected fresh 1281 MiB regular disk image')
        mbr = disk.read(SECTOR)
        if (mbr[:PARTITION_OFFSET] != b'\0' * PARTITION_OFFSET
                or mbr[510:] != b'\x55\xaa'
                or struct.unpack_from('<II', mbr, 454) != (FIRST_PARTITION, 768 * 2048)
                or mbr[446] != 128 or mbr[450] != 239
                or mbr[462] != 0 or mbr[466] != 131
                or struct.unpack_from('<II',mbr,470) != (769*2048,512*2048)
                or mbr[478:510] != b'\0' * 32):
            raise ValueError('Unexpected partition table')
        if disk.read((FIRST_PARTITION - 1) * SECTOR) != b'\0' * ((FIRST_PARTITION - 1) * SECTOR):
            raise ValueError('BIOS embedding area is not empty')
        boot[440:510] = mbr[440:510]
        disk.seek(0)
        disk.write(boot)
        disk.write(core.ljust(sectors * SECTOR, b'\0'))

if __name__ == '__main__':
    embed(*sys.argv[1:])
