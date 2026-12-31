"""Reconstruct the exact revised ISO from the verified original and a binary delta."""
import gzip
import hashlib
import json
from pathlib import Path
import sys

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def exact(infile, n):
    data = infile.read(n)
    if len(data) != n:
        raise ValueError("Unexpected premature EOF")
    return data

def transfer(infile, outfile, n, hashobj=None):
    while n:
        b = exact(infile, min(n, 1024*1024))
        if outfile is not None:
            outfile.write(b)
        if hashobj is not None:
            hashobj.update(b)
        n -= len(b)

def copy_original_payload(base, out, m):
    with base.open('rb') as f:
        f.seek(m['original_initrd_offset'])
        with gzip.GzipFile(fileobj=f) as cpio:
            while True:
                header = exact(cpio,110)
                if header[:6] != b'070701':
                    raise ValueError("Unexpected CPIO format")
                size = int(header[54:62],16)
                namesize = int(header[94:102],16)
                if not 1 <= namesize <= 4096:
                    raise ValueError("Invalid CPIO filename length")
                name = exact(cpio,namesize).rstrip(b'\0')
                exact(cpio, (-(110+namesize))%4)
                if name in (b'./disk.gz',b'disk.gz'):
                    if size != m['payload_bytes']:
                        raise ValueError("Original payload length mismatch")
                    h = hashlib.sha256()
                    transfer(cpio,out,size,h)
                    if h.hexdigest() != m['payload_sha256']:
                        raise ValueError("Original payload digest mismatch")
                    return
                if name == b'TRAILER!!!':
                    raise ValueError("Original payload missing")
                transfer(cpio,None,size)
                exact(cpio,(-size)%4)

def reconstruct(base, delta, manifest, out):
    m = json.loads(manifest.read_text())
    if digest(base) != m['old_iso_sha256']:
        raise ValueError("Original ISO digest mismatch")
    if delta.stat().st_size != m['delta_bytes'] or digest(delta) != m['delta_sha256']:
        raise ValueError("Delta digest mismatch")
    with out.open('xb') as f, gzip.open(delta,'rb') as data:
        transfer(data,f,m['payload_offset'])
        copy_original_payload(base,f,m)
        transfer(data,f,m['iso_bytes']-m['payload_offset']-m['payload_bytes'])
        if data.read(1):
            raise ValueError("Unexpected excess delta data")
    if out.stat().st_size != m['iso_bytes'] or digest(out) != m['iso_sha256']:
        raise ValueError("Reconstructed ISO digest mismatch")
    print("Verified reconstructed ISO:", out.stat().st_size, m['iso_sha256'])

if __name__ == '__main__':
    reconstruct(*map(Path,sys.argv[1:]))
