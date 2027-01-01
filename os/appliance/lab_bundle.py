"""Build 33 lab cohort only. Prepare an offline signing request and verify its response."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

# Public Ed25519 SPKI fingerprint of the inherited lab signing authority.
LAB_PIN = 'cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593'


def bundle(kernel, initrd, version, public_key, destination, signature=None):
    public = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', public_key, '-outform', 'DER'])
    if hashlib.sha256(public).hexdigest() != LAB_PIN:
        raise ValueError('Not the Build 33 lab trust anchor')
    if not 34 <= version < 2**53:
        raise ValueError('Expected a newer build')
    if kernel.stat().st_size + initrd.stat().st_size + 120 > 256 * 1024 * 1024:
        raise ValueError('Image exceeds appliance upload limit')
    linux, root = kernel.read_bytes(), initrd.read_bytes()
    if not linux or not root:
        raise ValueError('Empty image component')
    header = struct.pack('>8sQII32s', b'PR0TOS01', version, len(linux), len(root),
                         hashlib.sha256(linux + root).digest())
    if signature is None:
        target = destination / f'pr0tect-{version}.header'
        with target.open('xb') as out:
            out.write(header)
        return target
    sig = signature.read_bytes()
    if len(sig) != 64:
        raise ValueError('Invalid signature length')
    with tempfile.TemporaryDirectory() as tmp:
        key, request, reply = [Path(tmp)/name for name in ('public.der', 'header', 'response')]
        key.write_bytes(public)
        request.write_bytes(header)
        reply.write_bytes(sig)
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER',
                        '-inkey', key, '-in', request, '-rawin', '-sigfile', reply], check=True)
    target = destination / f'pr0tect-{version}.p0u'
    with target.open('xb') as out:
        out.write(header + sig)
        out.write(linux)
        out.write(root)
    return target


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'initrd', 'public_key', 'destination'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--version', required=True, type=int)
    parser.add_argument('--signature', type=Path)
    print(bundle(**vars(parser.parse_args())))
