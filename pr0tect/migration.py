"""Operator-only, encrypted transfer of managed listener definitions between appliances."""
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509

from .profile import Invalid, _shape, _unique
from .live import Listener, check
from .fabric import Fabric
from types import SimpleNamespace
from .restrictions import Restriction

MAGIC = b'pr0tect-listeners-v1\0'
MAXIMUM = 129*1024*1024


def cipher(password, salt):
    check(16<=len(password)<=512, 'Choose a transfer passphrase of 16–512 characters.')
    return AESGCM(hashlib.scrypt(password.encode(),salt=salt,n=65536,r=8,p=1,
                                 maxmem=128*1024*1024,dklen=32))


def read(path, limit):
    fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_size<=limit,'Invalid transfer file.')
        raw=f.read(limit+1)
        check(len(raw)<=limit,'Transfer file too large.')
        return raw


def validate(doc, bind, registry=None):
    _shape(doc,{'config','enabled'},{'restriction','route','context'})
    check(type(doc['enabled']) is bool,'Invalid listener state.')
    c=dict(doc['config'])
    if c.pop('fabric_version',None) is not None:
        check(doc.get('route') and registry,'Missing tenant routing context.')
    if c['kind'] in ('tls','https'):
        check(c['cert'] and c['key'],'Missing listener identity.')
    route=doc.get('route',{})
    network=registry.context(route.get('network','default')) if registry else None
    if doc.get('context'):
        check(doc['context']==network,'Register the same authorized tenant network before restoring.')
    item=Listener(c,bind,restoring=True,route=route,network=network)
    if registry:
        registry.check(item)
        registry.routes.items[c['name']]=item
    if doc.get('restriction') is not None:
        Restriction(doc['restriction'],None)
    return dict(doc,enabled=False)


def backup(folder, target, password, bind):
    files=sorted(folder.glob('*.json'))
    check(0<len(files)<=256,'Expected 1–256 listeners.')
    registry=Fabric(SimpleNamespace(folder=folder,items={},bind=bind))
    docs=[]
    for f in files:
        doc=validate(json.loads(read(f,524287),object_pairs_hook=_unique),bind,registry)
        check(doc['config']['name']==f.stem,'Unexpected service filename.')
        if doc.get('route',{}).get('network','default')!='default':
            doc['context']=registry.context(doc['route']['network'])
        docs.append(doc)
    salt,nonce=secrets.token_bytes(16),secrets.token_bytes(12)
    clear=json.dumps(docs,separators=(',',':')).encode()
    packet=MAGIC+salt+nonce+cipher(password,salt).encrypt(nonce,clear,MAGIC)
    check(len(packet)<=MAXIMUM,'Archive too large.')
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        path=Path(tmp)/'transfer'
        path.write_bytes(packet)
        path.chmod(0o600)
        os.link(path,target)
    return len(docs)


def restore(folder, source, password, bind):
    check(not folder.is_symlink() and not list(folder.glob('*.json')),
          'Restore requires a gateway with no existing listener files.')
    packet=read(source,MAXIMUM)
    check(packet.startswith(MAGIC) and len(packet)>len(MAGIC)+44,'Unrecognized listener archive.')
    body=packet[len(MAGIC):]
    try:
        clear=cipher(password,body[:16]).decrypt(body[16:28],body[28:],MAGIC)
    except InvalidTag:
        raise Invalid('Transfer authentication failed. Check the file and passphrase.') from None
    docs=json.loads(clear,object_pairs_hook=_unique)
    check(isinstance(docs,list) and 0<len(docs)<=256,'Invalid service count.')
    folder.mkdir(mode=0o700,exist_ok=True)
    registry=Fabric(SimpleNamespace(folder=folder,items={},bind=bind))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        for raw in docs:
            doc=validate(raw,bind,registry)
            doc.pop('context',None)
            c=doc['config']
            path=Path(tmp)/(c['name']+'.json')
            with path.open('xb') as f:
                os.fchmod(f.fileno(),0o600)
                f.write(json.dumps(doc,separators=(',',':')).encode())
                check(f.tell()<524288,'Listener too large.')
                f.flush()
                os.fsync(f.fileno())
        installed=[]
        try:
            for f in Path(tmp).iterdir():
                dest=folder/f.name
                os.link(f,dest)
                installed.append(dest)
        except BaseException:
            for dest in installed:
                dest.unlink(missing_ok=True)
            raise
    return len(docs)


def command(action):
    check(sys.stdin.isatty() and sys.stdout.isatty(),'Use a private interactive console.')
    address=str(ipaddress.IPv4Address(Path('/etc/pr0tect/address').read_text().strip()))
    home=Path.home()
    if action=='setup-link':
        from .operators import connect
        from contextlib import closing
        with closing(connect(home/'operators.sqlite')) as db, db:
            db.execute('BEGIN IMMEDIATE')
            check(not db.execute('SELECT 1 FROM operators LIMIT 1').fetchone(),'Already enrolled.')
            claim=secrets.token_urlsafe(32)
            db.execute('DELETE FROM setup')
            db.execute('INSERT INTO setup VALUES (?,?)',(hashlib.sha256(claim.encode()).digest(),time.time()+3600))
            db.commit()
        print('Private setup link valid for one hour. Verify the HTTPS certificate before use.')
        print(f'https://{address}:8787/setup#setup={claim}')
        return
    state=subprocess.check_output(['/usr/bin/systemctl','show','-p','ActiveState','--value','pr0tect.service'],
                                  timeout=10,text=True).strip()
    check(state=='inactive','Stop pr0tect before transferring listeners.')
    path=home/'listeners.p0'
    password=getpass.getpass('Transfer passphrase (16–512 characters): ')
    if action=='backup':
        check(password==getpass.getpass('Repeat transfer passphrase: '),'Passphrases differ.')
        count=backup(home/'listeners',path,password,address)
        print(f'Encrypted {count} listeners in {path}. Store the passphrase separately.')
    else:
        count=restore(home/'listeners',path,password,address)
        print(f'Restored {count} stopped listeners. Review each policy and certificate before enabling.')


def run(action):
    try:
        command(action)
    except Invalid:
        raise
    except (OSError,ValueError,TypeError,KeyError,RecursionError,x509.ExtensionNotFound,subprocess.SubprocessError):
        raise Invalid('Transfer failed. Check file ownership, free space, existing files and configuration.') from None
