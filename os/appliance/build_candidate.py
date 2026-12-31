"""Repack the exact, hash-pinned Build 30 lab ISO with reviewed management code.

No production signing key, update bundle, host device, mount, or release write.
Only temporary regular files and the development candidate directory are used.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re

import stat
import subprocess
import tempfile

BASE_SHA = '21f412c0cb157e1611479ac3e06d1d323192f561f2d85e630c10bbfc77fce6a3'
BASE_BYTES = 454852608
DISK_BYTES = 1343225856
BUILD = 31
OVERLAY = ('console.py', 'control.py', 'router.py', 'ui.py', 'dashboard.html')
DIGEST_FIELDS = ('disk.sha', 'disk-media.sha', 'disk-media.bytes')


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(*args):
    subprocess.run([str(x) for x in args], check=True)


def read_exact(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise ValueError('Truncated initramfs')
    return data


def transform_cpio(src, dst=None, replacements=None, inspect=()):
    """Stream one newc archive; replace only named single-link regular files."""
    replacements = replacements or {}
    selected = set(replacements) | set(inspect)
    found = {}
    while True:
        header = read_exact(src, 110)
        if header[:6] != b'070701':
            raise ValueError('Expected newc archive')
        fields = [int(header[p:p+8], 16) for p in range(6, 110, 8)]
        length, namesize = fields[6], fields[11]
        if not 1 <= namesize <= 4096 or fields[12] != 0:
            raise ValueError('Invalid newc metadata')
        name_raw = read_exact(src, namesize)
        if not name_raw.endswith(b'\0'):
            raise ValueError('Invalid newc name')
        name = name_raw[:-1].decode('utf-8')
        name = name[2:] if name.startswith('./') else name
        name_pad = read_exact(src, -(110+namesize) % 4)
        data = read_exact(src, length)
        payload_pad = read_exact(src, -length % 4)
        if name in selected:
            if name in found or not stat.S_ISREG(fields[1]) or fields[4] != 1:
                raise ValueError('Ambiguous or non-regular member: '+name)
            found[name] = data
            if name in replacements:
                data = replacements[name]
                # c_filesize is the seventh hexadecimal field.
                header = header[:54] + f'{len(data):08x}'.encode() + header[62:]
                payload_pad = bytes(-len(data) % 4)
        if dst is not None:
            dst.write(header + name_raw + name_pad)
            dst.write(data)
            dst.write(payload_pad)
        if name == 'TRAILER!!!':
            if length or set(found) != selected:
                raise ValueError('Missing requested initramfs member')
            if any(src.read()):
                raise ValueError('Unexpected content after archive trailer')
            if dst is not None:
                dst.write(bytes(-dst.tell() % 512))
            return found


def inspect_cpio(path, names):
    with gzip.open(path, 'rb') as src:
        return transform_cpio(src, inspect=names)


def patch_cpio(old, new, replacements):
    with gzip.open(old, 'rb') as src, new.open('xb') as raw:
        with gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0,
                           compresslevel=1) as dst:
            transform_cpio(src, dst, replacements)
    if inspect_cpio(new, replacements) != replacements:
        raise ValueError('Initramfs readback mismatch')


def unpack_disk(compressed, disk):
    size = 0
    with gzip.open(compressed, 'rb') as src, disk.open('xb') as dst:
        while chunk := src.read(1024*1024):
            size += len(chunk)
            if size > DISK_BYTES:
                raise ValueError('Oversized embedded disk')
            if chunk.count(0) == len(chunk):
                dst.seek(len(chunk), 1)
            else:
                dst.write(chunk)
        dst.truncate(size)
    if size != DISK_BYTES:
        raise ValueError('Incorrect embedded disk size')


def checksum_line(path):
    return (sha(path)+'  -\n').encode()


def extract(iso, path, dest):
    run('xorriso', '-osirrox', 'on', '-indev', iso, '-extract', path, dest)


def verify_boot_records(iso):
    report = subprocess.check_output(['xorriso', '-indev', str(iso),
                                      '-report_el_torito', 'plain'],
                                     stderr=subprocess.STDOUT, text=True)
    if not all(re.search(r'El Torito boot img\s*:\s*\d+\s+'+kind+r'\s+y\b',
                         report) for kind in ('BIOS', 'UEFI')):
        raise ValueError('Expected both bootable BIOS and UEFI media entries')


def build(base, output, source_commit):
    if not re.fullmatch('[0-9a-f]{40}', source_commit):
        raise ValueError('Full source commit SHA required')
    if base.stat().st_size != BASE_BYTES or sha(base) != BASE_SHA:
        raise ValueError('Base must be the exact verified Build 30 ISO')
    source = Path(__file__).resolve().parent
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='pr0tect-candidate-') as work:
        work = Path(work)
        disk_gz, installer = work/'base-disk.gz', work/'base-install.gz'
        verify_boot_records(base)
        extract(base, '/boot/disk.gz', disk_gz)
        extract(base, '/boot/install', installer)
        old_digests = inspect_cpio(installer, DIGEST_FIELDS)
        if (old_digests['disk-media.sha'] != checksum_line(disk_gz) or
                old_digests['disk-media.bytes'] != (str(disk_gz.stat().st_size)+'\n').encode()):
            raise ValueError('Base installer media metadata mismatch')
        disk = work/'disk.raw'
        unpack_disk(disk_gz, disk)
        if old_digests['disk.sha'] != checksum_line(disk):
            raise ValueError('Base embedded disk checksum mismatch')
        disk_gz.unlink()
        fat = str(disk)+'@@1048576'
        old_slot, new_slot = work/'old-initrd.gz', work/'new-initrd.gz'
        run('mcopy', '-i', fat, '::/A/initrd', old_slot)
        before = inspect_cpio(old_slot, ('version', 'trust.pem'))
        if before['version'].strip() != b'30':
            raise ValueError('Unexpected base slot version')
        replacements = {name: (source/name).read_bytes() for name in OVERLAY}
        replacements['version'] = (str(BUILD)+'\n').encode()
        patch_cpio(old_slot, new_slot, replacements)
        if inspect_cpio(new_slot, ('trust.pem',)) != {'trust.pem': before['trust.pem']}:
            raise ValueError('Existing lab trust authority changed')
        run('mcopy', '-o', '-i', fat, new_slot, '::/A/initrd')
        readback = work/'readback.gz'
        run('mcopy', '-i', fat, '::/A/initrd', readback)
        if sha(readback) != sha(new_slot):
            raise ValueError('Updated boot slot readback failed')
        if disk.stat().st_size != DISK_BYTES:
            raise ValueError('Disk geometry changed')
        payload = work/'disk.gz'
        with payload.open('xb') as f:
            subprocess.run(['gzip','-1nc',str(disk)], stdout=f, check=True)
        disk_hash = sha(disk)
        from_payload = work/'verify.raw'
        unpack_disk(payload, from_payload)
        if sha(from_payload) != disk_hash:
            raise ValueError('New compressed disk readback failed')
        from_payload.unlink()
        disk.unlink()
        updated = {'disk.sha': (disk_hash+'  -\n').encode(),
                   'disk-media.sha': checksum_line(payload),
                   'disk-media.bytes': (str(payload.stat().st_size)+'\n').encode()}
        new_install = work/'install'
        patch_cpio(installer, new_install, updated)
        iso = output/f'pr0tect-os-{BUILD}-management-lab-{source_commit[:12]}.iso'
        run('xorriso', '-indev', base, '-outdev', iso,
            '-map', payload, '/boot/disk.gz', '-map', new_install, '/boot/install',
            '-boot_image', 'any', 'replay', '-commit', '-end')
        verify_boot_records(iso)
        for member, expected in (('/boot/disk.gz', payload), ('/boot/install', new_install)):
            actual = work/'final-extract'
            extract(iso, member, actual)
            if sha(actual) != sha(expected):
                raise ValueError('Final ISO payload readback mismatch')
            actual.unlink()
        digest = sha(iso)
        (output/'SHA256SUMS').write_text(f'{digest}  {iso.name}\n')
        manifest = dict(build=BUILD, source_commit=source_commit, base_sha256=BASE_SHA,
                        iso=iso.name, iso_sha256=digest, iso_bytes=iso.stat().st_size,
                        installed_disk_sha256=disk_hash, signing='existing lab public authority; no update bundle',
                        profile='isolated fresh-install lab candidate',
                        source_sha256={name:hashlib.sha256(data).hexdigest() for name,data in replacements.items()})
        (output/'candidate.json').write_text(json.dumps(manifest, indent=2)+'\n')
        print(f'Candidate Build {BUILD}: {iso.name}; SHA-256 {digest}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('source_commit')
    args = parser.parse_args()
    build(args.base, args.output, args.source_commit)
