"""Reassemble tested lab media, with both input and output pinned."""
import hashlib,subprocess as sp,sys
from pathlib import Path
import shutil

base=Path(sys.argv[1]).resolve()
parts=Path(__file__).resolve().parent
def check(path,digest):
    with path.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=digest:
            raise ValueError('Invalid media '+str(path))
def pipe(cmd,path):
    with open(path,'wb') as out:sp.run(cmd,stdout=out,check=True)
def patch(key):
    sp.run(['xdelta3','-f','-d','-s','original',str(parts/(key+'.xd')),'modified'],check=True)
def extract(offset,size):
    with base.open('rb') as src,open('component.gz','wb') as out:
        src.seek(offset)
        while size:
            data=src.read(min(size,1048576))
            if not data:raise EOFError
            size-=len(data)
            out.write(data)

check(base,'21f412c0cb157e1611479ac3e06d1d323192f561f2d85e630c10bbfc77fce6a3')
extract(192*2048,340117430)
pipe(['gzip','-dc','component.gz'],'disk.raw')
sp.run(['mcopy','-i','disk.raw@@1048576','::/A/initrd','original.gz'],check=True)
for comp in ['slot','installer']:
    if comp=='installer':extract(166265*2048,83710536)
    pipe(['gzip','-dc','original.gz' if comp=='slot' else 'component.gz'],'original')
    patch(comp)
    pipe(['gzip','-1nc','modified'],comp+'.gz')
with open('disk.raw','r+b') as d:
    Path('original').write_bytes(d.read(260*1024**2))
    patch('disk')
    d.seek(0)
    d.write(Path('modified').read_bytes())
    d.seek(134853632)
    with open('slot.gz','rb') as f:shutil.copyfileobj(f,d)
pipe(['gzip','-1nc','disk.raw'],'disk.gz')
with base.open('rb') as src:
    head=src.read(192*2048)
    src.seek(166265*2048+83710536)
    Path('original').write_bytes(head+src.read())
patch('iso')
out=Path('pr0tect-os-31.iso')
with out.open('wb') as dst,open('modified','rb') as src:
    for name,start in [('disk.gz',192*2048),('installer.gz',166644*2048)]:
        dst.write(src.read(start-dst.tell()))
        with open(name,'rb') as f:shutil.copyfileobj(f,dst)
    shutil.copyfileobj(src,dst)
check(out,'7576d02bfa0e174c3747e592148fbfbdcbd172131ac418a2c4acd9a2976f4654')
print('Build 31 SHA-256 verified')
