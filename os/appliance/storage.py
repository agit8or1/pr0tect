"""Bounded persistence and read-only filesystem status for the data partition."""
import json
import os
from pathlib import Path
import tempfile

ROOT=Path('/data')
MAX_HISTORY=64
MAX_BYTES=128*1024

def status(root=ROOT):
    if not os.path.ismount(root):
        return {'state':'Unavailable','total':0,'free':0}
    values=os.statvfs(root)
    return {'state':'Mounted','total':values.f_blocks*values.f_frsize,
            'free':values.f_bavail*values.f_frsize}

def read_history(path):
    try:
        with path.open('rb') as f:
            data=json.loads(f.read(MAX_BYTES+1))
        if not isinstance(data,list) or len(data)>MAX_HISTORY:
            return []
        for row in data:
            if (not isinstance(row,dict) or not {'id','at','level','message','ack'}<=row.keys()
                or type(row['id']) is not int or row['id']<1
                or type(row['at']) is not int or row['level'] not in ('info','warning','critical')
                or not isinstance(row['message'],str) or len(row['message'])>500
                or row['ack'] is not None and not isinstance(row['ack'],str)):
                return []
        return data
    except (OSError,ValueError,TypeError,RecursionError):
        return []

def write_history(path, history):
    blob=json.dumps(history[:MAX_HISTORY],ensure_ascii=True).encode()
    if len(blob)>MAX_BYTES:
        raise ValueError('Incident history exceeds storage quota')
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.history-')
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(blob); f.flush(); os.fsync(f.fileno())
        os.replace(name,path)
        dirfd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
        try: os.fsync(dirfd)
        finally: os.close(dirfd)
    finally:
        Path(name).unlink(missing_ok=True)
