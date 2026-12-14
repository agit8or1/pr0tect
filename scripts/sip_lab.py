"""Disposable two-extension SIP switch for native PJSUA endpoints. Linux only."""
import asyncio
from contextlib import AsyncExitStack
import json
from pathlib import Path
import secrets
import socket
import sys
import tempfile

from pr0tect.relay import LOCAL,Relay



def check(value):
    if not value:
        raise ValueError('Unexpected SIP signaling state.')


class Switch:
    def __init__(self,port):
        self.address = f'{LOCAL}:{port}'.encode()
        self.registrations = {}
        self.dialog = None
        self.events = []
        self.tag = secrets.token_hex(8).encode()

    def handle(self,packet,peer,extension):
        check(len(self.events)<5)
        check(extension in (b'101',b'102') and peer[0]==LOCAL and len(packet)<=8192)
        head,body = packet.split(b'\r\n\r\n',1)
        first,*lines = head.split(b'\r\n')
        def values(name):
            return [v.strip() for k,sep,v in (line.partition(b':') for line in lines)
                    if sep and k.lower()==name]
        def one(name):
            value, = values(name)
            return value
        check(int(one(b'content-length'))==len(body))
        method = one(b'cseq').split()[1]
        call = one(b'call-id')
        check(len(call)<=128)
        prefix = b'<sip:'+extension+b'@'
        if method==b'REGISTER':
            check(first==b'REGISTER sip:'+self.address+b' SIP/2.0' and
                  one(b'to').startswith(prefix) and one(b'from').removeprefix(b'<').startswith(prefix[1:])
                  and one(b'contact').startswith(prefix) and not body)
            check(self.registrations.get(extension,peer)==peer and self.dialog is None)
            check(all(ext==extension or addr!=peer for ext,addr in self.registrations.items()))
            self.registrations[extension]=peer
            headers = [b'SIP/2.0 200 OK',b'Via: '+one(b'via'),b'From: '+one(b'from'),
                       b'To: '+one(b'to')+b';tag='+self.tag,b'Call-ID: '+call,
                       b'CSeq: '+one(b'cseq'),b'Contact: '+one(b'contact'),
                       b'Expires: 180',b'Content-Length: 0']
            return peer,b'\r\n'.join(headers)+b'\r\n\r\n'
        check(len(self.registrations)==2 and self.registrations[extension]==peer)
        other = b'102' if extension==b'101' else b'101'
        target = self.registrations[other]
        branch = b'SIP/2.0/UDP '+self.address+b';branch=z9hG4bK'+self.tag+method
        if first.startswith(b'SIP/2.0 '):
            check(extension==b'102' and call==self.dialog and values(b'via')[0].replace(b';received=127.0.0.1',b'',1)==branch)
            code = first.split()[1]
            check(code in (b'100',b'180',b'183',b'200'))
            check(method in (b'INVITE',b'BYE'))
            check(self.events and self.events[-1]==method.decode())
            if code==b'200':
                self.events.append(method.decode()+' 200')
            lines.remove(next(line for line in lines if line.lower().startswith(b'via:')))
        else:
            check(extension==b'101' and first.split()[0]==method and one(b'from').removeprefix(b'<').startswith(prefix[1:]))
            check(one(b'to').removeprefix(b'<').startswith(b'sip:102@') and method in (b'INVITE',b'ACK',b'BYE'))
            if method==b'INVITE':
                check(self.dialog is None and first==b'INVITE sip:102@'+self.address+b' SIP/2.0')
                self.dialog = call
                lines.insert(0,b'Record-Route: <sip:'+self.address+b';lr>')
            if method==b'ACK':
                check(self.events==['INVITE','INVITE 200'])
            elif method==b'BYE':
                check(self.events==['INVITE','INVITE 200','ACK'])
            check(self.dialog==call and int(one(b'max-forwards'))>0)
            hops = int(one(b'max-forwards'))
            lines = [line for line in lines if not line.lower().startswith((b'route:',b'max-forwards:'))]
            lines.insert(0,b'Max-Forwards: '+str(hops-1).encode())
            lines.insert(0,b'Via: '+branch)
            self.events.append(method.decode())
        return target,b'\r\n'.join([first,*lines])+b'\r\n\r\n'+body


async def run(binary):
    from ssh_lab import stop
    loop = asyncio.get_running_loop()
    async with AsyncExitStack() as stack:
        root = stack.enter_context(tempfile.TemporaryDirectory())
        def bind():
            sock = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            sock.bind((LOCAL,0))
            sock.setblocking(False)
            return sock
        server = bind()
        relay = Relay('udp',server.getsockname()[1],allow=[LOCAL],limit=2,idle=15)
        port = await relay.start()
        stack.push_async_callback(relay.close)
        pbx = Switch(port)
        phones = {}
        allowed = {}
        async def receive():
            data,peer = await loop.sock_recvfrom(server,16384)
            ext, = [allowed[src] for src,session in relay.sessions.items() if src in allowed
                    and session.transport and session.transport.get_extra_info('sockname')==peer]
            target,reply = pbx.handle(data,peer,ext)
            await loop.sock_sendto(server,reply,target)
        async with asyncio.timeout(12):
            for ext in ('101','102'):
                sock = bind()
                addr = sock.getsockname()
                allowed[addr] = ext.encode()
                sock.close()
                phone = await asyncio.create_subprocess_exec(Path(binary).resolve(),'--no-tcp',
                    '--null-audio','--no-tones','--auto-answer=200','--max-calls=1',
                    '--log-level=0','--app-log-level=0','--bound-addr='+LOCAL,'--ip-addr='+LOCAL,
                    '--local-port='+str(addr[1]),'--rtp-port=0',f'--id=sip:{ext}@{LOCAL}:{port}',
                    f'--registrar=sip:{LOCAL}:{port}',cwd=root,env={'HOME':root},
                    stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL)
                stack.push_async_callback(stop,phone)
                phones[ext] = phone
                await receive()
                check(ext.encode() in pbx.registrations)
            phones['101'].stdin.write(f'm\nsip:102@{LOCAL}:{port}\n'.encode())
            while 'ACK' not in pbx.events:
                await receive()
            await asyncio.sleep(.25)
            phones['101'].stdin.write(b'h\n')
            while 'BYE 200' not in pbx.events:
                await receive()
            check(pbx.events==['INVITE','INVITE 200','ACK','BYE','BYE 200'])
            check(relay.stats['admitted']==2 and relay.stats['errors']==0)
            return dict(registered=2,events=pbx.events,visibility='UDP counters only')


if __name__=='__main__':
    print(json.dumps(asyncio.run(run(sys.argv[1]))))
