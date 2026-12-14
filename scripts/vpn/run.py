"""OpenVPN control-plane interoperability. No TUN device, routes or forwarded payloads."""
import asyncio
from contextlib import AsyncExitStack
import os
from pathlib import Path
import socket
import tempfile

from pr0tect.certificates import PEM,_issue,_read
from pr0tect.relay import LOCAL,Relay
from pr0tect.store import utcnow


def require(ok):
    if not ok:
        raise RuntimeError('VPN lab assertion failed')


async def stop(p):
    if p.returncode is None:
        try:
            p.terminate()
            await asyncio.wait_for(p.wait(),3)
        except TimeoutError:
            p.kill()
            await p.wait()
        except ProcessLookupError:
            pass


async def reached(p,label):
    while line:=await p.stdout.readline():
        if label in line:
            return
        if b'Options error' in line or b'VERIFY ERROR' in line or b'Exiting due' in line:
            raise RuntimeError(line.decode(errors='replace')[:160])
    raise RuntimeError('OpenVPN exited before '+label.decode())


def arguments(role,proto,port):
    require(role in ('server','client') and proto in ('tcp','udp') and 1024<=port<=65535)
    transport = 'udp4' if proto=='udp' else 'tcp4-'+role
    other = 'server' if role=='client' else 'client'
    args = ['openvpn','--dev','null','--proto',transport,'--tls-'+role,'--ca','root.pem',
            '--key',role+'.pem','--cert',role+'.pem','--verify-x509-name',other,'name',
            '--data-ciphers','AES-256-GCM','--cipher','AES-256-GCM','--verb','3',
            '--ifconfig-noexec','--route-noexec','--script-security','0']
    if role=='server':
        return args+['--dh','none','--local',LOCAL,'--lport',str(port)]
    return args+['--remote',LOCAL,str(port),'--nobind']


async def check(protocol,folder):
    async with AsyncExitStack() as stack:
        async def spawn(role,port):
            p = await asyncio.create_subprocess_exec(*arguments(role,protocol,port),cwd=folder,
                     stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.PIPE,
                     stderr=asyncio.subprocess.STDOUT)
            stack.push_async_callback(stop,p)
            return p
        port = 18548
        server = await spawn('server',port)
        await reached(server,b'Listening for incoming TCP' if protocol=='tcp' else b'link local')
        relay = Relay(protocol,port,allow=[LOCAL],limit=1,idle=30)
        listener = await relay.start()
        stack.push_async_callback(relay.close)
        if protocol=='udp':
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind(('127.0.0.2',0))
                sock.sendto(b'fixture',(LOCAL,listener))
                while not relay.stats['denied']:
                    await asyncio.sleep(.01)
        else:
            reader,writer = await asyncio.open_connection(LOCAL,listener,local_addr=('127.0.0.2',0))
            try:
                require(await reader.read(1)==b'')
            finally:
                writer.close()
        require(relay.stats['denied']==1 and not relay.sessions)
        client = await spawn('client',listener)
        await asyncio.gather(*(reached(p,b'Initialization Sequence Completed') for p in (server,client)))
        require(relay.stats['admitted']==1 and len(relay.sessions)==1 and not relay.stats['errors'])
        print('OpenVPN',protocol,'mutual TLS initialized, one admitted and one refused, no inner traffic')


async def main():
    require(set(os.listdir('/sys/class/net'))=={'lo'} and os.geteuid()!=0
            and Path('/.dockerenv').exists() and not Path('/dev/net/tun').exists())
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        issuer = _read(_issue(utcnow(),'Synthetic VPN issuer'))
        (root/'root.pem').write_bytes(issuer[0].public_bytes(PEM))
        for role in ('server','client'):
            pem = root/(role+'.pem')
            pem.touch(mode=0o600)
            pem.write_bytes(_issue(utcnow(),role,issuer=issuer,hostname='localhost',client=role=='client'))
        for protocol in ('udp','tcp'):
            await asyncio.wait_for(check(protocol,root),25)


if __name__=='__main__':
    asyncio.run(main())
