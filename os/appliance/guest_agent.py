"""Minimal, read-only QEMU Guest Agent protocol compatibility.

Only the named virtio port is accepted. No network socket, exec, filesystem,
password, shutdown, clock-setting or freeze RPCs are implemented. This is not
upstream qemu-ga; it exposes only the bounded discovery RPCs below.
"""
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time

# Python isolated mode deliberately omits the script directory. Restore only
# the trusted, bundled runtime directory before loading our local helper.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import isolate

PORT_NAME='org.qemu.guest_agent.0'
UID=65528
LIMIT=8192
DISCONNECT_ERRORS={errno.EIO,errno.ENXIO,errno.ENODEV,errno.EPIPE}
COMMANDS=('guest-sync','guest-sync-delimited','guest-ping','guest-info','guest-get-time',
          'guest-get-osinfo','guest-get-host-name','guest-network-get-interfaces')


def channel(sysfs=Path('/sys/class/virtio-ports'), dev=Path('/dev')):
    for port in sorted(sysfs.glob('vport*'))[:64]:
        if not re.fullmatch(r'vport[0-9]+p[0-9]+',port.name):
            continue
        try:
            if (port/'name').read_text().strip()!=PORT_NAME:
                continue
            path=dev/port.name
            if stat.S_ISCHR(path.lstat().st_mode):
                return path
        except OSError:
            continue
    return None


def dmi(root=Path('/sys/class/dmi/id')):
    def read(name):
        try:
            return (root/name).read_text()[:128].strip()
        except OSError:
            return ''
    vendor,model=read('sys_vendor'),read('product_name')
    combined=(vendor+' '+model).lower()
    platform=next((label for mark,label in [('qemu','QEMU/KVM'),('kvm','QEMU/KVM'),('vmware','VMware'),('virtualbox','VirtualBox'),('microsoft corporation virtual machine','Hyper-V'),('xen','Xen')] if mark in combined),'Physical or unknown')
    return {'vendor':vendor,'model':model,'platform':platform}


def interfaces():
    raw=subprocess.check_output(['/usr/bin/ip','-j','address','show'],timeout=3)
    rows=[]
    for link in json.loads(raw)[:64]:
        row={'name':str(link['ifname'])[:32],'ip-addresses':[]}
        mac=link.get('address','')
        if re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}',mac):
            row['hardware-address']=mac
        for address in link.get('addr_info',[])[:32]:
            if address.get('family') not in ('inet','inet6'):
                continue
            value=ipaddress.ip_interface(f"{address['local']}/{address['prefixlen']}")
            row['ip-addresses'].append({'ip-address':str(value.ip),'ip-address-type':f'ipv{value.version}','prefix':value.network.prefixlen})
        rows.append(row)
    return rows


def response(raw,version):
    ident=None
    try:
        request=json.loads(raw)
        if type(request) is not dict or set(request)-{'execute','arguments','id'}:
            raise ValueError
        if 'id' in request:
            ident=request['id']
            if type(ident) not in (int,str) or isinstance(ident,str) and len(ident)>128:
                raise ValueError
        command=request.get('execute');args=request.get('arguments',{})
        if type(command) is not str or type(args) is not dict:
            raise ValueError
        if command not in COMMANDS:
            out={'error':{'class':'CommandNotFound','desc':'RPC not supported by pr0tect read-only agent'}}
        else:
            if command in ('guest-sync','guest-sync-delimited'):
                if set(args)!={'id'} or type(args['id']) is not int or not -(2**63)<=args['id']<2**63:
                    raise ValueError
                result=args['id']
            else:
                if args:
                    raise ValueError
                if command=='guest-ping': result={}
                elif command=='guest-info':
                    result={'version':f'pr0tect-{version}','supported_commands':[{'name':c,'enabled':True,'success-response':True} for c in COMMANDS]}
                elif command=='guest-get-time': result=time.time_ns()
                elif command=='guest-get-host-name': result={'host-name':os.uname().nodename}
                elif command=='guest-get-osinfo':
                    u=os.uname();result={'name':'pr0tect OS','pretty-name':f'pr0tect OS Build {version}','id':'pr0tect','version-id':str(version),'kernel-release':u.release,'kernel-version':u.version,'machine':u.machine}
                elif command=='guest-network-get-interfaces': result=interfaces()
            out={'return':result}
        if ident is not None: out['id']=ident
        data=json.dumps(out,separators=(',',':')).encode()+b'\n'
        if command=='guest-sync-delimited' and 'return' in out: data=b'\xff'+data
        return data
    except (ValueError,TypeError,KeyError,OSError,UnicodeError,subprocess.SubprocessError,RecursionError):
        return b'{"error":{"class":"GenericError","desc":"Invalid or unavailable request"}}\n'


class Stream:
    def __init__(self):
        self.data=bytearray();self.discard=False

    def feed(self,chunk,version):
        for byte in chunk:
            if byte==255:
                self.data.clear();self.discard=False
            elif byte==10:
                if not self.discard and self.data.strip():
                    yield response(bytes(self.data),version)
                self.data.clear();self.discard=False
            elif not self.discard:
                if len(self.data)>=LIMIT:
                    self.data.clear();self.discard=True
                else: self.data.append(byte)


def serve():
    path=channel()
    if path is None: return
    version=int(Path('/version').read_text())
    fd=os.open(path,os.O_RDWR|os.O_NONBLOCK|os.O_NOCTTY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if not stat.S_ISCHR(os.fstat(fd).st_mode): return
        isolate.restrict(UID,())
        stream=Stream()
        while True:
            if not select.select([fd],[],[],2)[0]: continue
            try: chunk=os.read(fd,4096)
            except BlockingIOError: continue
            except OSError as error:
                if error.errno not in DISCONNECT_ERRORS: raise
                chunk=b''
            if not chunk:
                # A disconnected host must not cause a busy loop or preserve a partial RPC.
                stream=Stream();time.sleep(.25);continue
            for data in stream.feed(chunk,version):
                end=time.monotonic()+2
                while data and time.monotonic()<end and select.select([],[fd],[],.2)[1]:
                    try: data=data[os.write(fd,data):]
                    except BlockingIOError: continue
                    except OSError as error:
                        if error.errno not in DISCONNECT_ERRORS: raise
                        stream=Stream();time.sleep(.25);break
    finally:
        os.close(fd)


def start():
    if channel() is None: return None
    return subprocess.Popen([sys.executable,'-IB','/guest_agent.py'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True)


if __name__=='__main__': serve()
