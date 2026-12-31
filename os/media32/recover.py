"""Reconstruct the exact tested Build 32 lab ISO, not a production release."""
import hashlib,shutil,subprocess as sp,sys
from pathlib import Path
import base64
base=Path(sys.argv[1]).resolve()
parts=Path(__file__).resolve().parent
def check(path,digest):
    with path.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=digest:raise ValueError('Invalid media '+str(path))
def pipe(cmd,path):
    with open(path,'wb') as out:sp.run(cmd,stdout=out,check=True)
def patch(key):
    encoded=parts/(key+'.xd.b64')
    raw=Path(key+'.xd')
    raw.write_bytes(base64.b64decode(encoded.read_bytes(),validate=True))
    sp.run(['xdelta3','-f','-d','-s','original',str(raw),'modified'],check=True)
def extract(offset,size,out):
    with base.open('rb') as src,open(out,'wb') as dst:
        src.seek(offset)
        while size:
            data=src.read(min(size,1048576))
            if not data:raise EOFError
            size-=len(data);dst.write(data)
check(base,'7576d02bfa0e174c3747e592148fbfbdcbd172131ac418a2c4acd9a2976f4654')
extract(192*2048,340892203,'base-disk.gz')
with open('disk.raw','wb') as dst:
    p=sp.Popen(['gzip','-dc','base-disk.gz'],stdout=sp.PIPE)
    while data:=p.stdout.read(1048576):
        if data.count(0)==len(data):dst.seek(len(data),1)
        else:dst.write(data)
    dst.truncate()
    if p.wait()!=0:raise ValueError('Disk decompression failed')
check(Path('disk.raw'),'a421d94b508fa5f9e13cd9beca34f877c7bf29a6cb3820195465eed5016ada67')
sp.run(['mcopy','-i','disk.raw@@1048576','::/A/initrd','original.gz'],check=True)
pipe(['gzip','-dc','original.gz'],'original');patch('slot')
pipe(['gzip','-1nc','modified'],'slot.gz')
extract(166644*2048,83710748,'base-install.gz')
pipe(['gzip','-dc','base-install.gz'],'original');patch('installer')
pipe(['gzip','-1nc','modified'],'installer.gz')
with open('disk.raw','r+b') as d:
    Path('original').write_bytes(d.read(3*1024**2));patch('diskmeta')
    d.seek(0);d.write(Path('modified').read_bytes())
    start=2634752+(32282-2)*4096;end=254411776
    d.seek(start);size=end-start
    while size:
        data=bytes(min(size,1048576));d.write(data);size-=len(data)
    with open('slot.gz','rb') as src:shutil.copyfileobj(src,d)
check(Path('disk.raw'),'e0a8962fadd25f39bfe900ac521717eb5ef053116b2aaa31d63fbf854001aee5')
pipe(['gzip','-1nc','disk.raw'],'disk.gz')
with base.open('rb') as src,open('original','wb') as dst:
    dst.write(src.read(192*2048))
    src.seek(192*2048+340892203)
    dst.write(src.read(166644*2048-src.tell()))
    src.seek(166644*2048+83710748);shutil.copyfileobj(src,dst)
patch('iso')
out=Path('pr0tect-os-32.iso')
with out.open('wb') as dst,open('modified','rb') as src:
    for name,start in [('disk.gz',192*2048),('installer.gz',166645*2048)]:
        dst.write(src.read(start-dst.tell()))
        with open(name,'rb') as f:shutil.copyfileobj(f,dst)
    shutil.copyfileobj(src,dst)
check(out,'24a0f639590f5ac8e66426b597fdde01c22db94844547162cae8e56a528b4dd0')
print('Build 32 SHA-256 verified')
