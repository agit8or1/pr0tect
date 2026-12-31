"""Verify and reconstruct exact Build 30 ISO using immutable Build 29 media.
All binary hashes are checked before publication. This is packaging plumbing,
not an end-user download process."""
import gzip,hashlib,struct,sys,subprocess,json,shutil
from pathlib import Path
B=1024*1024
Z=bytes(B)
BASE_SHA='d02a665bb7c188583d9a31849a66d7eb0ea957846a9a600476e9a5e18e6c9693'
TARGET_SHA='21f412c0cb157e1611479ac3e06d1d323192f561f2d85e630c10bbfc77fce6a3'
TARGET_BYTES=454852608
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def exact(s,n):
    b=s.read(n)
    if len(b)!=n:raise ValueError('Unexpected EOF')
    return b
def copy(s,o,n,sparse=False):
    while n:
        b=exact(s,min(B,n));n-=len(b)
        if sparse and b==Z[:len(b)]:o.seek(len(b),1)
        else:o.write(b)
def extract(iso,offset,length,out,sparse=False):
    class Limit:
        def __init__(self,f,n):self.f=f;self.n=n
        def read(self,n=-1):
            if n<0:n=self.n
            b=self.f.read(min(n,self.n));self.n-=len(b);return b
    with iso.open('rb') as f,out.open('xb') as o:
        f.seek(offset)
        with gzip.GzipFile(fileobj=Limit(f,length)) as g:
            while b:=g.read(B):
                if sparse and b==Z[:len(b)]:o.seek(len(b),1)
                else:o.write(b)
            o.truncate(o.tell())
def patch(base,delta,out,expected_size):
    with base.open('rb') as src,gzip.open(delta,'rb') as d,out.open('xb') as o:
        while op:=d.read(1):
            if op==b'\0':n=struct.unpack('<Q',exact(d,8))[0];s=d
            elif op==b'\1':
                off,n=struct.unpack('<QQ',exact(d,16))
                if off+n>base.stat().st_size:raise ValueError('Invalid copy')
                src.seek(off);s=src
            else:raise ValueError('Invalid command')
            if not 0<n<=expected_size-o.tell():raise ValueError('Unexpected size')
            copy(s,o,n,True)
        if o.tell()!=expected_size:raise ValueError('Incorrect delta output length')
        o.truncate(o.tell())
def gz(raw,out):
    with out.open('xb') as f:subprocess.run(['gzip','-1nc',str(raw)],stdout=f,check=True)
def main(base,parts,tmp,out):
    if sha(base)!=BASE_SHA:raise ValueError('Wrong base ISO')
    cfg=json.loads((parts/'manifest.json').read_text());a,b=cfg['old'],cfg['new']
    olddisk=tmp/'old.disk';oldinstall=tmp/'old.install.cpio';oldslot=tmp/'old.slot.cpio'
    extract(base,a['iso_disk_offset'],a['iso_disk_size'],olddisk,True)
    extract(base,a['iso_install_offset'],a['iso_install_size'],oldinstall)
    if sha(olddisk)!=a['disk_hash'] or sha(oldinstall)!=a['install_sha']:raise ValueError('Old parts failed hash')
    slot=tmp/'old.slot.gz'
    with olddisk.open('r+b') as f,slot.open('xb') as s:
        f.seek(a['slot_offset']);copy(f,s,a['slot_size'])
        f.seek(a['slot_offset'])
        remaining=a['slot_size']
        while remaining:
            n=min(B,remaining);f.write(Z[:n]);remaining-=n
    if sha(slot)!=a['slot_sha']:raise ValueError('Old slot hash')
    extract(slot,0,slot.stat().st_size,oldslot);slot.unlink()
    if sha(oldslot)!=a['slot_raw_sha']:raise ValueError('Old raw slot hash')
    newdisk=tmp/'new.disk';newinstall=tmp/'new.install.cpio';newslot=tmp/'new.slot.cpio'
    patch(olddisk,parts/'disk.patch.gz',newdisk,b['disk_size']);olddisk.unlink()
    patch(oldinstall,parts/'install.cpio.patch.gz',newinstall,b['install_raw_size']);oldinstall.unlink()
    patch(oldslot,parts/'slot.cpio.patch.gz',newslot,b['slot_raw_size']);oldslot.unlink()
    if sha(newinstall)!=b['install_sha'] or sha(newslot)!=b['slot_raw_sha']:raise ValueError('Raw CPIO hash')
    slot=tmp/'new.slot.gz';gz(newslot,slot);newslot.unlink()
    if slot.stat().st_size!=b['slot_size'] or sha(slot)!=b['slot_sha']:raise ValueError('Slot compression hash')
    with newdisk.open('r+b') as f,slot.open('rb') as s:f.seek(b['slot_offset']);copy(s,f,b['slot_size'])
    slot.unlink()
    if sha(newdisk)!=b['disk_hash']:raise ValueError('Disk hash')
    disk=tmp/'new.disk.gz';gz(newdisk,disk);newdisk.unlink()
    install=tmp/'new.install.gz';gz(newinstall,install);newinstall.unlink()
    if disk.stat().st_size!=b['iso_disk_size'] or install.stat().st_size!=b['iso_install_size']:raise ValueError('Compression mismatch')
    with gzip.open(parts/'iso-skeleton.gz','rb') as skeleton,out.open('xb') as f:
        copy(skeleton,f,b['iso_disk_offset'])
        with disk.open('rb') as s:copy(s,f,disk.stat().st_size)
        copy(skeleton,f,b['iso_install_offset']-f.tell())
        with install.open('rb') as s:copy(s,f,install.stat().st_size)
        copy(skeleton,f,TARGET_BYTES-f.tell())
        if skeleton.read(1):raise ValueError('Excess skeleton')
    disk.unlink();install.unlink()
    if out.stat().st_size!=TARGET_BYTES or sha(out)!=TARGET_SHA:raise ValueError('Final ISO hash mismatch')
    print('Build 30 exact ISO verified',TARGET_BYTES,TARGET_SHA)
if __name__=='__main__':
    main(*map(Path,sys.argv[1:]))
