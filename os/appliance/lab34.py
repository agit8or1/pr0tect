"""Derive development media from verified 33. Run in an empty temporary directory."""
import gzip
import os
from paired_update import authority, pair
import hashlib
import subprocess as sp
import sys
from pathlib import Path

src = Path(__file__).resolve().parent
base = Path(sys.argv[1]).resolve()
version = int((src/'build.sh').read_text().split('\nmedia_version=')[1].splitlines()[0])
key = Path(os.environ['SIGNING_KEY']).resolve(strict=True)
public = authority(key, os.environ['PROTECT_SIGNING_PIN'])
if version < 36:
    raise ValueError('Development version must follow the base')

def digest(name):
    with open(name,'rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()

def run(*args):
    sp.run(args,check=True)

def revise(name,output,changes):
    # Preserve all metadata and untouched newc entries without extracting device files.
    with gzip.open(name,'rb') as inp, open(output,'wb') as dest:
        with gzip.GzipFile(filename='',fileobj=dest,mode='wb',compresslevel=1,mtime=0) as out:
            while True:
                header=inp.read(110)
                if header[:6]!=b'070701':
                    raise ValueError('invalid initramfs')
                n=int(header[94:102],16)
                path=inp.read(n)
                inp.read(-(110+n)%4)
                size=int(header[54:62],16)
                data=inp.read(size)
                inp.read(-size%4)
                key=path[:-1].decode().removeprefix('./')
                if key in changes:
                    data=changes.pop(key)
                    header=header[:54]+b'%08x'%len(data)+header[62:]
                out.write(header+path+bytes(-(110+n)%4))
                out.write(data)
                out.write(bytes(-len(data)%4))
                if key=='TRAILER!!!':
                    out.write(bytes(-out.tell()%512))
                    break
            if changes or inp.read().strip(b'\0'):
                raise ValueError('unexpected archive contents')

if digest(base)!='877068ae924eb247aa7bf4d0aba4fa4ecb90d412262f6907ebf1b0d016edf3f8':
    raise ValueError('wrong base ISO')
run('xorriso','-osirrox','on','-indev',base,'-extract','/boot/disk.gz','disk.gz','-extract','/boot/install','install')
with gzip.open('disk.gz','rb') as f, open('disk.raw','xb') as disk:
    while block:=f.read(1048576):
        if block.count(0)==len(block):
            disk.seek(len(block),1)
        else:
            disk.write(block)
    disk.truncate()
Path('disk.gz').unlink()
fat='disk.raw@@1048576'
run('mcopy','-i',fat,'::/A/initrd','slot.gz')
files={key:(src/key).read_bytes() for key in ('dashboard.html','console.py','control.py','ui.py','edge.py','tunnels.py')}
revise('slot.gz','new.gz',dict(files,**{'trust.pem':public},version=f'{version}\n'.encode()))
run('mcopy','-o','-i',fat,'new.gz','::/A/initrd')
run('mcopy','-i',fat,'::/A/initrd','check.gz')
if digest('check.gz')!=digest('new.gz'):
    raise ValueError('slot readback failed')
run('mcopy','-i',fat,'::/A/linux','kernel')
package = pair(Path('kernel'),Path('check.gz'),version,public,key,Path('.'))
Path('release-public.pem').write_bytes(public)
with open('disk.gz','xb') as out:
    sp.run(['gzip','-1nc','disk.raw'],stdout=out,check=True)
revise('install','install34',{'disk.sha':(digest('disk.raw')+'  -\n').encode(),
    'disk-media.sha':(digest('disk.gz')+'  -\n').encode(),
    'disk-media.bytes':str(Path('disk.gz').stat().st_size).encode()+b'\n'})
iso=f'pr0tect-os-{version}.iso'
run('xorriso','-indev',base,'-outdev',iso,'-map','disk.gz','/boot/disk.gz','-map','install34','/boot/install','-boot_image','any','replay','-commit','-end')
run('xorriso','-indev',iso,'-compare','disk.gz','/boot/disk.gz','-compare','install34','/boot/install')
Path(f'SHA256SUMS-{version}').write_text(digest(iso)+'  '+iso+'\n'+digest(package)+'  '+package.name+'\n')
