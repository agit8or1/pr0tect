"""Restricted loopback DNS monitor for synthetic .test names. No query logging."""
import asyncio
from collections import Counter
from dataclasses import dataclass
import re
import socket
from struct import Struct

from .profile import Invalid
from .relay import LOCAL

HEADER = Struct('!6H')
PAIR = Struct('!HH')
RR = Struct('!HHIH')
LENGTH = Struct('!H')
TYPES = {'A':1,'AAAA':28,'TXT':16}
MAX_REPLY = 16384


def require(ok):
    if not ok:
        raise Invalid('Unsupported or malformed DNS lab message.')


def labels(name):
    require(isinstance(name,str) and name.isascii())
    parts = name.lower().split('.')
    require(len(name)<=253 and len(parts)>1 and parts[-1]=='test')
    require(all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in parts))
    return b''.join(bytes([len(p)])+p.encode('ascii') for p in parts)+b'\0'


def exception(value):
    require(isinstance(value,str))
    name,sep,kind = value.partition(':')
    if not sep or kind not in TYPES:
        raise Invalid('Specify a .test name and A, AAAA or TXT.')
    return labels(name),TYPES[kind]


@dataclass(frozen=True)
class Query:
    ident: int
    flags: int
    question: bytes
    key: tuple
    size: int
    edns: bool

    def reply(self,flags,answers=()):
        opt = b'\0'+RR.pack(41,1232,0,0) if self.edns else b''
        head = HEADER.pack(self.ident,0x8000|self.flags|flags,1,len(answers),0,int(self.edns))
        return head+self.question+b''.join(answers)+opt


def parse(data):
    require(17<=len(data)<=512)
    ident,flags,qd,an,ns,ar = HEADER.unpack_from(data)
    require(flags in (0,256) and (qd,an,ns)==(1,0,0) and ar in (0,1))
    pos = HEADER.size
    while pos<len(data) and data[pos]:
        require(data[pos]<=63)
        pos += data[pos]+1
    require(pos-12<255 and pos+5<=len(data))
    kind,cls = PAIR.unpack_from(data,pos+1)
    require(cls==1)
    end = pos+5
    size = 512
    if ar:
        require(end+11==len(data) and data[end]==0)
        code,limit,version,length = RR.unpack_from(data,end+1)
        require(code==41 and version==length==0)
        size = min(1232,max(512,limit))
    else:
        require(end==len(data))
    return Query(ident,flags,data[12:end],(data[12:pos+1].lower(),kind),size,bool(ar))


def validated(q,data,tcp):
    require(12<=len(data)<=MAX_REPLY)
    ident,flags,qd,an,ns,ar = HEADER.unpack_from(data)
    require(ident==q.ident and flags&0x8000 and flags&0x0100==q.flags and not flags&0x7870)
    require(qd==1 and ns==0 and ar<=1 and an<=128 and data[12:].startswith(q.question))
    pos = 12+len(q.question)
    require((flags&15) in (0,2,3,5) and (not flags&15 or not an))
    if flags&0x200:
        require(not tcp and not an and not flags&15)
    for _ in range(an):
        if data[pos:pos+2]==b'\xc0\x0c':
            pos += 2
        else:
            name = q.question[:-4]
            require(data[pos:pos+len(name)].lower()==name.lower())
            pos += len(name)
        require(pos+10<=len(data))
        kind,cls,ttl,length = RR.unpack_from(data,pos)
        pos += 10
        require(kind==q.key[1] and cls==1 and length and pos+length<=len(data))
        end = pos+length
        if kind==16:
            while pos<end:
                pos += 1+data[pos]
            require(pos==end)
        else:
            require(length=={1:4,28:16}.get(kind))
        pos = end
    if ar:
        require(q.edns and pos+11==len(data) and data[pos]==0)
        code,_,flags_ext,length = RR.unpack_from(data,pos+1)
        require(code==41 and flags_ext==length==0)
        pos += 11
    require(pos==len(data))
    if not tcp and len(data)>q.size:
        return q.reply(0x200)
    return data


async def read_frame(reader,limit):
    n, = LENGTH.unpack(await reader.readexactly(2))
    require(12<=n<=limit)
    return await reader.readexactly(n)


async def exchange(port,data,tcp):
    if tcp:
        reader,writer = await asyncio.open_connection(LOCAL,port)
        try:
            writer.write(LENGTH.pack(len(data))+data)
            await writer.drain()
            return await read_frame(reader,MAX_REPLY)
        finally:
            writer.close()
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        await loop.sock_connect(sock,(LOCAL,port))
        await loop.sock_sendall(sock,data)
        return await loop.sock_recv(sock,MAX_REPLY+1)


class Listener(asyncio.DatagramProtocol):
    """One question per TCP connection, with the same policy on UDP."""
    def __init__(self,handler):
        self.handler = handler
        self.tasks = set()
        self.stats = Counter()
        self.live = False

    async def start(self,port=0):
        require(not self.live and type(port) is int and (port==0 or 1024<=port<=65535))
        loop = asyncio.get_running_loop()
        for attempt in range(8):
            self.server = await asyncio.start_server(self.accept,LOCAL,port,start_serving=False,limit=1024)
            self.port = self.server.sockets[0].getsockname()[1]
            try:
                self.udp,_ = await loop.create_datagram_endpoint(lambda:self,local_addr=(LOCAL,self.port))
                break
            except OSError:
                self.server.close()
                await self.server.wait_closed()
                if port or attempt==7:
                    raise
        self.live = True
        await self.server.start_serving()
        return self.port

    def accept(self,reader,writer):
        self.submit(reader,writer,None)

    def datagram_received(self,data,addr):
        self.submit(data,None,addr)

    def submit(self,source,writer,addr):
        if not self.live or len(self.tasks)>=32:
            if writer:
                writer.close()
            self.stats['busy'] += 1
            return
        task = asyncio.create_task(self.handle(source,writer,addr))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def handle(self,source,writer,addr):
        try:
            async with asyncio.timeout(3):
                tcp = writer is not None
                data = await read_frame(source,512) if tcp else source
                q = parse(data)
                self.stats['tcp' if tcp else 'udp'] += 1
                reply = await self.handler(q,data,tcp)
                if tcp:
                    writer.write(LENGTH.pack(len(reply))+reply)
                    await writer.drain()
                else:
                    self.udp.sendto(reply,addr)
        except (Invalid,OSError,asyncio.IncompleteReadError):
            self.stats['dropped'] += 1
        finally:
            if writer:
                writer.close()

    async def close(self):
        self.live = False
        self.server.close()
        self.udp.close()
        pending = list(self.tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending,return_exceptions=True)
        await self.server.wait_closed()


class Monitor(Listener):
    def __init__(self,upstream,allow):
        require(type(upstream) is int and 1024<=upstream<=65535 and len(allow)<=64)
        self.upstream = upstream
        self.allow = frozenset(exception(value) for value in allow)
        super().__init__(self.forward)

    async def start(self,port=0):
        require(port!=self.upstream)
        bound = await super().start(port)
        if bound==self.upstream:
            await self.close()
            raise Invalid('Choose another loopback port.')
        return bound

    async def forward(self,q,data,tcp):
        if q.key not in self.allow:
            self.stats['refused'] += 1
            return q.reply(5)
        try:
            async with asyncio.timeout(2):
                reply = validated(q,await exchange(self.upstream,data,tcp),tcp)
        except (Invalid,OSError,asyncio.IncompleteReadError):
            self.stats['upstream_error'] += 1
            return q.reply(2)
        self.stats['truncated' if reply[2]&2 else 'validated'] += 1
        return reply


def question(name,kind,ident=1,size=None):
    opt = b'' if size is None else b'\0'+RR.pack(41,size,0,0)
    return HEADER.pack(ident,256,1,0,0,int(bool(opt)))+labels(name)+PAIR.pack(TYPES[kind],1)+opt


def answer(kind,body):
    return b'\xc0\x0c'+RR.pack(kind,1,60,len(body))+body


async def fixture(q,data,tcp):
    if q.key[0]==labels('missing.test'):
        return q.reply(3)
    if q.key[0]==labels('mismatch.test'):
        return bytes([data[0]^1])+q.reply(0)[1:]
    if q.key[1]==16:
        count = 4 if q.key[0]==labels('medium.test') else 32
        records = [answer(16,bytes([240])+bytes([65+i%26])*239+bytes([65+i//26])) for i in range(count)]
    else:
        records = [answer(q.key[1],socket.inet_pton(socket.AF_INET,'192.0.2.1') if q.key[1]==1
                          else socket.inet_pton(socket.AF_INET6,'2001:db8::1'))]
    return q.reply(0x400,records)


async def demo():
    """Compare the complete expected wire bytes, including the TCP retry."""
    upstream = Listener(fixture)
    await upstream.start()
    try:
        allow = ['portal.test:A','portal.test:AAAA','large.test:TXT','medium.test:TXT',
                 'missing.test:A','mismatch.test:A']
        monitor = Monitor(upstream.port,allow)
        await monitor.start()
        try:
            async def send(name,kind,tcp,size=None):
                data = question(name,kind,ident=0x1324,size=size)
                reply = await asyncio.wait_for(exchange(monitor.port,data,tcp),4)
                q = parse(data)
                require(validated(q,reply,tcp)==reply)
                return q,reply
            for tcp in (False,True):
                for kind in ('A','AAAA'):
                    q,reply = await send('portal.test',kind,tcp)
                    require(reply==await fixture(q,b'',tcp))
                q,reply = await send('missing.test','A',tcp)
                require(reply==q.reply(3))
                q,reply = await send('portal.test','TXT',tcp)
                require(reply==q.reply(5))
                q,reply = await send('mismatch.test','A',tcp)
                require(reply==q.reply(2))
            q,medium = await send('medium.test','TXT',False,1232)
            require(512<len(medium)<=1232 and medium==await fixture(q,b'',False))
            q,short = await send('large.test','TXT',False)
            require(short==q.reply(0x200))
            q,large = await send('large.test','TXT',True)
            require(len(large)>4096 and large==await fixture(q,b'',True))
            require(upstream.stats==Counter(tcp=5,udp=6))
            require(monitor.stats==Counter(udp=7,tcp=6,refused=2,truncated=1,upstream_error=2,validated=8))
            return dict(passed=True,udp=7,tcp=6,refused=2,mismatched=2,edns_bytes=len(medium),
                        retry_bytes=len(large),answers=32)
        finally:
            await monitor.close()
    finally:
        await upstream.close()


async def serve(inv,args):
    import json
    inv.require(admin=True)
    monitor = Monitor(args.upstream,args.allow)
    port = await monitor.start(args.port)
    try:
        print(json.dumps(dict(address=LOCAL,port=port,transports=['udp','tcp'],
                              exceptions=len(monitor.allow))),flush=True)
        while True:
            await asyncio.sleep(1)
            inv.require(admin=True)
    finally:
        await monitor.close()
        print(json.dumps(dict(monitor.stats)),flush=True)
