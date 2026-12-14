"""Real loopback sockets, ephemeral ports and no privileged networking."""
import asyncio
import unittest

from pr0tect.relay import Relay, LOCAL, MAX_PACKET
from pr0tect.profile import Invalid


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data,addr)


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.messages = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.messages.put_nowait(data)


async def echo(reader,writer):
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    finally:
        writer.close()


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def wait_for_count(self,relay,label):
        async def poll():
            while not relay.stats[label]:
                await asyncio.sleep(.005)
        await asyncio.wait_for(poll(),2)

    async def tcp(self,port):
        r,w = await asyncio.open_connection(LOCAL,port)
        self.addCleanup(w.close)
        return r,w

    async def udp(self,port):
        sock,client = await asyncio.get_running_loop().create_datagram_endpoint(
            Client,remote_addr=(LOCAL,port))
        self.addCleanup(sock.close)
        return sock,client.messages

    async def test_tcp_limits_expiry_and_restart(self):
        origin = await asyncio.start_server(echo,LOCAL,0)
        self.addCleanup(origin.close)
        target = origin.sockets[0].getsockname()[1]
        denied = Relay('tcp',target)
        self.addAsyncCleanup(denied.close)
        r,w = await self.tcp(await denied.start())
        self.assertEqual(await asyncio.wait_for(r.read(),1),b'')
        self.assertEqual(denied.stats['denied'],1)
        relay = Relay('tcp',target,allow=[LOCAL],limit=1,idle=.25)
        self.addAsyncCleanup(relay.close)
        port = await relay.start()
        r,w = await self.tcp(port)
        w.write(b'abc'*30000)
        self.assertEqual(await asyncio.wait_for(r.readexactly(90000),2),b'abc'*30000)
        second,_ = await self.tcp(port)
        self.assertEqual(await asyncio.wait_for(second.read(),1),b'')
        self.assertEqual(relay.stats['full'],1)
        await self.wait_for_count(relay,'expired')
        self.assertEqual(await asyncio.wait_for(r.read(),1),b'')
        old,_ = await self.tcp(port)
        await relay.close()
        self.assertEqual(await asyncio.wait_for(old.read(),1),b'')
        self.assertFalse(relay.sessions)
        await relay.start(port)
        fresh,stream = await self.tcp(port)
        stream.write(b'after')
        stream.write_eof()
        self.assertEqual(await asyncio.wait_for(fresh.read(),2),b'after')

    async def test_udp_limits_expiry_and_restart(self):
        origin,_ = await asyncio.get_running_loop().create_datagram_endpoint(Echo,local_addr=(LOCAL,0))
        self.addCleanup(origin.close)
        target = origin.get_extra_info('sockname')[1]
        denied = Relay('udp',target,allow=['127.0.0.2'])
        self.addAsyncCleanup(denied.close)
        client,q = await self.udp(await denied.start())
        client.sendto(b'denied')
        await self.wait_for_count(denied,'denied')
        self.assertTrue(q.empty())
        relay = Relay('udp',target,allow=[LOCAL],limit=1,idle=.25)
        self.addAsyncCleanup(relay.close)
        port = await relay.start()
        left,lq = await self.udp(port)
        right,rq = await self.udp(port)
        for msg in (b'one',b'two'):
            left.sendto(msg)
        for msg in (b'one',b'two'):
            self.assertEqual(await asyncio.wait_for(lq.get(),2),msg)
        right.sendto(b'drop')
        await self.wait_for_count(relay,'full')
        left.sendto(b'x'*(MAX_PACKET+1))
        await self.wait_for_count(relay,'oversize')
        await self.wait_for_count(relay,'expired')
        right.sendto(b'new')
        self.assertEqual(await asyncio.wait_for(rq.get(),2),b'new')
        self.assertTrue(lq.empty())
        await relay.close()
        self.assertFalse(relay.sessions)
        await relay.start(port)
        left.sendto(b'restart')
        self.assertEqual(await asyncio.wait_for(lq.get(),2),b'restart')

    async def test_refuse_unsafe_settings(self):
        for options in (dict(idle=float('nan')),dict(limit=True),dict(allow=['0.0.0.0/0']),
                        dict(allow=['::1']),dict(limit=129)):
            with self.assertRaises(Invalid):
                Relay('tcp',8456,**options)
        with self.assertRaises(Invalid):
            await Relay('udp',8456).start(8456)
