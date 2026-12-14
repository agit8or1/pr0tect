"""IPv4 loopback transport lab. No protocol decoding, payload logs or external listeners."""
import asyncio
from collections import Counter
from ipaddress import IPv4Network
import math
import socket

from .profile import Invalid

LOCAL = '127.0.0.1'
MAX_PACKET = 16384


class _Replies(asyncio.DatagramProtocol):
    def __init__(self, relay, peer):
        self.relay, self.peer = relay, peer
        self.transport = None
        self.pending = []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        relay = self.relay
        if relay.sessions.get(self.peer) is self and relay.live:
            if len(data) > MAX_PACKET:
                relay.stats['oversize'] += 1
                return
            relay.front.sendto(data, self.peer)
            relay.touch(self.peer)
            relay.stats['replies'] += 1

    def error_received(self, exc):
        self.relay.stats['errors'] += 1


class Relay(asyncio.DatagramProtocol):
    def __init__(self, protocol, upstream, *, allow=(), limit=16, idle=30):
        if (protocol not in ('tcp','udp') or type(upstream) is not int or not 1024 <= upstream <= 65535
                or type(limit) is not int or not 1 <= limit <= 128
                or type(idle) not in (int,float) or not 0.05 <= idle <= 3600 or not math.isfinite(idle)
                or not isinstance(allow,(tuple,list)) or len(allow)>64):
            raise Invalid('Invalid loopback transport policy.')
        try:
            self.networks = tuple(IPv4Network(s) for s in allow if isinstance(s,str))
        except ValueError:
            raise Invalid('Invalid peer network.') from None
        if len(self.networks) != len(allow) or any(not n.is_loopback for n in self.networks):
            raise Invalid('Only IPv4 loopback networks are supported.')
        self.protocol, self.target = protocol, (LOCAL,upstream)
        self.limit, self.idle = limit,idle
        self.sessions, self.timers, self.tasks = {},{},set()
        self.stats = Counter()
        self.live = False
        self.front = self.server = None

    async def start(self, port=0, *, paused=False):
        if (self.live or type(port) is not int or (port and not 1024 <= port <= 65535)
                or port == self.target[1]):
            raise Invalid('Choose a separate local listener.')
        self.loop = asyncio.get_running_loop()
        if self.protocol == 'tcp':
            self.server = await asyncio.start_server(self._accept,LOCAL,port,backlog=self.limit)
            self.port = self.server.sockets[0].getsockname()[1]
        else:
            self.front,_ = await self.loop.create_datagram_endpoint(lambda:self,local_addr=(LOCAL,port))
            self.port = self.front.get_extra_info('sockname')[1]
        self.live = not paused
        if self.port == self.target[1]:
            await self.close()
            raise Invalid('Refusing a relay loop.')
        return self.port

    def _admit(self, peer):
        from ipaddress import IPv4Address
        if not self.live or not any(IPv4Address(peer[0]) in n for n in self.networks):
            self.stats['denied'] += 1
            return False
        if len(self.sessions) >= self.limit:
            self.stats['full'] += 1
            return False
        self.stats['admitted'] += 1
        return True

    def touch(self, peer):
        if peer not in self.sessions:
            return
        if peer in self.timers:
            self.timers[peer].cancel()
        self.timers[peer] = self.loop.call_later(self.idle,self._expire,peer)

    def _expire(self, peer):
        self.stats['expired'] += 1
        self._drop(peer)

    def _drop(self, peer):
        self.timers.pop(peer).cancel()
        session = self.sessions.pop(peer)
        if self.protocol == 'tcp':
            session.cancel()
        elif session.transport:
            session.transport.close()

    def _spawn(self, coro):
        task = self.loop.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def _accept(self, reader, writer):
        peer = writer.get_extra_info('peername')
        if not peer or peer in self.sessions or not self._admit(peer):
            writer.close()
            return
        task = self._spawn(self._stream(peer,reader,writer))
        self.sessions[peer] = task
        self.touch(peer)
        def finished(done):
            writer.close()
            if self.sessions.get(peer) is done:
                del self.sessions[peer]
                self.timers.pop(peer).cancel()
        task.add_done_callback(finished)

    async def _connect(self):
        return await asyncio.open_connection(*self.target)

    async def _stream(self, peer, reader, writer):
        async def pump(source, destination):
            while True:
                chunk = await source.read(MAX_PACKET)
                if not chunk:
                    destination.write_eof()
                    return
                destination.write(chunk)
                await destination.drain()
                self.touch(peer)
        remote = None
        paths = []
        try:
            upstream, remote = await asyncio.wait_for(self._connect(),5)
            paths = [self.loop.create_task(pump(reader,remote)),self.loop.create_task(pump(upstream,writer))]
            await asyncio.gather(*paths)
        except (OSError,asyncio.TimeoutError,RuntimeError):
            self.stats['errors'] += 1
        finally:
            for path in paths:
                path.cancel()
            if remote:
                remote.close()
            writer.close()
            await asyncio.gather(*paths,return_exceptions=True)

    def datagram_received(self, data, addr):
        if not self.live or len(data) > MAX_PACKET:
            self.stats['oversize'] += 1
            return
        session = self.sessions.get(addr)
        if not session:
            if not self._admit(addr):
                return
            session = self.sessions[addr] = _Replies(self,addr)
            self.touch(addr)
            self._spawn(self._associate(session,data))
        elif session.pending is None:
            session.transport.sendto(data)
            self.touch(addr)
        elif len(session.pending) < 8:
            session.pending.append(data)
        else:
            self.stats['opening_drops'] += 1

    async def _associate(self, session, data):
        peer = session.peer
        try:
            transport,_ = await self.loop.create_datagram_endpoint(
                lambda:session,local_addr=(LOCAL,0),remote_addr=self.target,family=socket.AF_INET)
            if self.sessions.get(peer) is session:
                transport.sendto(data)
                for queued in session.pending:
                    transport.sendto(queued)
                session.pending = None
            else:
                transport.close()
        except OSError:
            self.stats['errors'] += 1
            if self.sessions.get(peer) is session:
                self._drop(peer)

    async def close(self):
        self.live = False
        if self.server:
            self.server.close()
        if self.front:
            self.front.close()
        for peer in list(self.sessions):
            self._drop(peer)
        await asyncio.gather(*list(self.tasks),return_exceptions=True)
        if self.server:
            await self.server.wait_closed()
        await asyncio.sleep(0)


async def serve(inv, args):
    inv.require(admin=True)
    relay = Relay(args.protocol,args.upstream,allow=args.allow,limit=args.limit,idle=args.idle)
    port = await relay.start(args.port)
    try:
        print(f'{args.protocol.upper()} lab on {LOCAL}:{port}',flush=True)
        while True:
            await asyncio.sleep(1)
            inv.require(admin=True)
    finally:
        await relay.close()
        print(dict(relay.stats),flush=True)
