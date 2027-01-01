"""Offline publisher. Stage a signed .p0u as GitHub-compatible parts, never sign or push."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

PART = 16 * 1024 * 1024


def prepare(package: Path, trust: Path, output: Path) -> dict:
    if not 121 <= package.stat().st_size <= 256 * 1024 * 1024:
        raise ValueError('Package outside appliance size limits')
    data = package.read_bytes()
    magic, build, kernel, initrd, expected = struct.unpack('>8sQII32s', data[:56])
    if (magic != b'PR0TOS01' or not 0 < build < 2**53 or not kernel or not initrd
            or len(data) != 120 + kernel + initrd or hashlib.sha256(data[120:]).digest() != expected):
        raise ValueError('Invalid package')
    with tempfile.TemporaryDirectory() as temp:
        header, signature = Path(temp)/'header', Path(temp)/'signature'
        header.write_bytes(data[:56])
        signature.write_bytes(data[56:120])
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', trust, '-rawin',
                        '-in', header, '-sigfile', signature], check=True)
    digest = hashlib.sha256(data).hexdigest()
    metadata = dict(build=build, size=len(data), sha256=digest)
    output.mkdir(parents=True, exist_ok=False)
    parts = output/digest
    parts.mkdir()
    for index, start in enumerate(range(0, len(data), PART)):
        (parts/f'{index}.part').write_bytes(data[start:start+PART])
    (output/'stable.json').write_text(json.dumps(metadata, sort_keys=True) + '\n')
    return metadata


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path)
    parser.add_argument('trusted_public_key', type=Path)
    parser.add_argument('new_staging_directory', type=Path)
    args = parser.parse_args()
    print(prepare(args.package, args.trusted_public_key, args.new_staging_directory))
