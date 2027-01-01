"""Create and read back the OS update from the same bytes as the installer."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile
from prepare_channel import prepare


def authority(key, pin):
    public = sp.check_output(['openssl', 'pkey', '-in', key, '-pubout'])
    der = sp.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=public)
    if len(der) != 44 or hashlib.sha256(der).hexdigest() != pin:
        raise ValueError('Wrong or missing release signing pin')
    return public


def pair(kernel, initrd, version, public, key, out):
    linux, root = kernel.read_bytes(), initrd.read_bytes()
    if not linux or not root or not 36 <= version < 2**53 or len(linux)+len(root)+120 > 256*1024**2:
        raise ValueError('Invalid build or size')
    payload = linux + root
    header = struct.pack('>8sQII32s', b'PR0TOS01', version, len(linux), len(root),
                         hashlib.sha256(payload).digest())
    target = out/f'pr0tect-{version}.p0u'
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        folder = Path(tmp)
        request, trust, candidate = folder/'header', folder/'trust.pem', folder/'bundle'
        request.write_bytes(header)
        trust.write_bytes(public)
        signature = sp.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',key,'-in',request])
        if len(signature) != 64:
            raise ValueError('Expected an Ed25519 signature')
        candidate.write_bytes(header+signature+payload)
        manifest = prepare(candidate, trust, folder/'channel')
        if manifest['build'] != version or candidate.read_bytes()[120:] != payload:
            raise ValueError('Package readback mismatch')
        os.link(candidate, target)
    return target
