"""Disposable libclamav worker. Only file bytes enter the scan protocol."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time

# Public libclamav.so.12 API in clamav.h. Require detached signatures (1.5+).
DB_FLAGS = 0x1000 | 0x2000 | 0x2 | 0x8 | 0x400000
U = c.c_uint
P = c.c_void_p
S = c.c_char_p


def checked(result):
    if result:
        raise RuntimeError('Engine error '+str(result))


class Scanner:
    def __init__(self,folder,certs):
        self.lib=lib=c.CDLL('libclamav.so.12')
        def api(name,result,*args):
            fn=getattr(lib,name)
            fn.restype=result
            fn.argtypes=args
        api('cl_retver',S)
        api('cl_init',c.c_int,U)
        api('cl_engine_new',P)
        api('cl_engine_set_num',c.c_int,P,c.c_int,c.c_longlong)
        api('cl_engine_set_str',c.c_int,P,c.c_int,S)
        api('cl_load',c.c_int,S,P,c.POINTER(U),U)
        api('cl_engine_compile',c.c_int,P)
        api('cl_scandesc',c.c_int,c.c_int,S,c.POINTER(S),c.POINTER(c.c_ulong),P,P)
        version=lib.cl_retver().decode('ascii')
        if not version.startswith('1.5.'):
            raise RuntimeError('Requires ClamAV 1.5.x')
        checked(lib.cl_init(0))
        self.engine=engine=lib.cl_engine_new()
        if not engine:
            raise RuntimeError('No engine')
        checked(lib.cl_engine_set_str(engine,37,bytes(certs)))
        # Expanded scan bytes, single file, nesting, child files and milliseconds.
        for key,value in [(0,32<<20),(1,16<<20),(2,12),(3,256),(31,2500),(39,1)]:
            checked(lib.cl_engine_set_num(engine,key,value))
        files=[]
        total=0
        for name in ('main','daily','bytecode'):
            choices=[p for p in (folder/(name+'.cvd'),folder/(name+'.cld')) if p.is_file()]
            if len(choices)!=1 or choices[0].is_symlink():
                raise RuntimeError('Missing or ambiguous '+name+' database')
            path=choices[0]
            with path.open('rb') as src:
                header=src.read(512).rstrip().split(b':')
                src.seek(0)
                digest=hashlib.file_digest(src,'sha256').hexdigest()
            revision=int(header[2])
            stamp=int(header[8])
            if not (folder/f'{name}-{revision}.cvd.sign').is_file():
                raise RuntimeError('Missing detached signature')
            count=U()
            checked(lib.cl_load(bytes(path),engine,c.byref(count),DB_FLAGS))
            with path.open('rb') as src:
                if not count.value or hashlib.file_digest(src,'sha256').hexdigest()!=digest:
                    raise RuntimeError('Database changed while loading')
            files.append(dict(name=name,revision=revision,signatures=count.value,sha256=digest,published=stamp))
            total+=count.value
        checked(lib.cl_engine_compile(engine))
        self.report=dict(engine=version,signatures=total,files=files,loaded=int(time.time()))

    def scan(self,body):
        # Enable parsers and alert on scan limits, encrypted archives and documents.
        options=(U*5)(4,0x1fff,0xc4,0,0)
        name=S()
        with os.fdopen(os.memfd_create('upload',os.MFD_CLOEXEC),'w+b') as stream:
            stream.write(body)
            stream.seek(0)
            result=self.lib.cl_scandesc(stream.fileno(),None,c.byref(name),None,self.engine,options)
            if result==1:
                return 'restricted' if (name.value or b'').startswith(b'Heuristics.') else 'detected'
            checked(result)
            return 'clean'


def main():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    scanner=Scanner(Path(sys.argv[1]),Path(sys.argv[2]))
    if scanner.scan(b'pr0tect benign file check')!='clean':
        raise RuntimeError('Control failed')
    print(json.dumps(scanner.report),flush=True)
    while True:
        size=sys.stdin.buffer.read(4)
        if not size:
            return
        n=int.from_bytes(size,'big')
        if len(size)!=4 or not 0<n<=1048576:
            raise ValueError('Invalid size')
        body=sys.stdin.buffer.read(n)
        if len(body)!=n:
            return
        print(scanner.scan(body),flush=True)
        del body


if __name__=='__main__':
    main()
