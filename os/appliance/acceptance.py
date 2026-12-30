"""Read-only lab acceptance checks for an installed disk image and a signed UI bundle."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile


def verify(image,bundle,public,pin,expected_build=17):
    der=subprocess.check_output(['openssl','pkey','-pubin','-in',public,'-outform','DER'])
    if hashlib.sha256(der).hexdigest()!=pin:
        raise ValueError('Signing authority mismatch')
    raw=bundle.read_bytes()
    tag,build,k,i,digest=struct.unpack('>8sQII32s',raw[:56])
    if (tag!=b'PR0TOS01' or build!=expected_build or len(raw)!=120+k+i or not k or not i
            or hashlib.sha256(raw[120:]).digest()!=digest):
        raise ValueError(f'Invalid Build {expected_build} bundle')
    with tempfile.TemporaryDirectory() as folder:
        tmp=Path(folder)
        (tmp/'header').write_bytes(raw[:56])
        (tmp/'sig').write_bytes(raw[56:120])
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',public,'-rawin',
                        '-in',tmp/'header','-sigfile',tmp/'sig'],check=True)
        for name,expected in [('linux',raw[120:120+k]),('initrd',raw[120+k:])]:
            subprocess.run(['mcopy','-i',str(image.resolve())+'@@1048576','::/A/'+name,tmp/name],check=True)
            if (tmp/name).read_bytes()!=expected:
                raise ValueError('Installed slot differs from signed package')
    print(f'Verified Build {expected_build} slot A against signed bundle')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name in ('disk','bundle','public'):
        parser.add_argument(name,type=Path)
    parser.add_argument('pin')
    parser.add_argument('--build', type=int, default=17, help='expected numeric build; default preserves Build 17 compatibility')
    args=parser.parse_args()
    verify(args.disk,args.bundle,args.public,args.pin,args.build)
