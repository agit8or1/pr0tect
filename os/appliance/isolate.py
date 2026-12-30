"""Linux DHCP privilege separation. No network-administration or filesystem override capability."""
import ctypes
import os
from pathlib import Path
import stat

CLIENT=65529
SERVER=65530
RELAY=65531
NETWORK=(10,13)  # NET_BIND_SERVICE and NET_RAW


def restrict(uid,caps=NETWORK):
    libc=ctypes.CDLL(None,use_errno=True)
    def must(rc):
        if rc!=0:
            raise OSError(ctypes.get_errno(),'DHCP privilege setup')
    must(libc.prctl(38,1,0,0,0))  # no_new_privs
    for n in range(int(Path('/proc/sys/kernel/cap_last_cap').read_text())+1):
        if n not in caps:
            must(libc.prctl(24,n,0,0,0))
    must(libc.prctl(8,1,0,0,0))  # keep permitted capabilities until capset
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    mask=sum(1<<n for n in caps)
    header=(ctypes.c_uint32*2)(0x20080522,0)
    data=(ctypes.c_uint32*6)(mask,mask,mask,0,0,0)
    must(libc.capset(header,data))
    for n in caps:
        must(libc.prctl(47,2,n,0,0))  # ambient set for exec


def check(pid,uid):
    fields=dict(s.split(':',1) for s in Path('/proc',str(pid),'status').read_text().splitlines() if ':' in s)
    return (fields['Uid'].split()==[str(uid)]*4 and fields['NoNewPrivs'].strip()=='1' and
            int(fields['CapBnd'],16)&~sum(1<<n for n in NETWORK)==0)


def directory(path,uid):
    path.mkdir(mode=0o700,exist_ok=True)
    os.chown(path,uid,uid)


def read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Invalid state file')
        data=f.read(limit+1)
        if len(data)>limit:
            raise ValueError('Oversize state file')
        return data
