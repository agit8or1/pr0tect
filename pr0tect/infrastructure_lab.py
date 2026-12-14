"""Fixed wire exchanges for three independent loopback transport checks."""
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import socket

from .profile import Invalid
from .relay import LOCAL, Relay


def require(ok):
    if not ok:
        raise Invalid('Unexpected infrastructure lab result.')


# LDAPv3 anonymous bind (message 1), then unbind (message 2).
LDAP = (
    (bytes.fromhex('300c 020101 6007 020103 0400 8000'),
     bytes.fromhex('300c 020101 6107 0a0100 0400 0400')),
    (bytes.fromhex('3005 020102 4200'),b''),
)

# MQTT 3.1.1 clean session, QoS 1 publish to lab, ping and disconnect.
MQTT = (
    (b'\x10\x0f\x00\x04MQTT\x04\x02\x00\x1e\x00\x03lab',b'\x20\x02\x00\x00'),
    (b'\x32\x09\x00\x03lab\x00\x01ok',b'\x40\x02\x00\x01'),
    (b'\xc0\x00',b'\xd0\x00'),
    (b'\xe0\x00',b''),
)

# SNMPv2c, synthetic community, request ID 7, sysUpTime.0 = 100 ticks.
GET = bytes.fromhex('3023 020101 04036c6162 a019 020107 020100 020100 300e 300c 06082b06010201010300 0500')
RESPONSE = bytes.fromhex('3024 020101 04036c6162 a21a 020107 020100 020100 300f 300d 06082b06010201010300 430164')


async def tcp_check(frames):
    completed = asyncio.Event()
    sessions = 0
    tasks = set()

    async def fixture(reader,writer):
        nonlocal sessions
        sessions += 1
        task = asyncio.current_task()
        tasks.add(task)
        try:
            async with asyncio.timeout(3):
                for expected,reply in frames:
                    if await reader.readexactly(len(expected))!=expected:
                        return
                    if reply:
                        writer.write(reply)
                        await writer.drain()
                if await reader.read(1)==b'':
                    completed.set()
        except (OSError,asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            tasks.discard(task)

    async with AsyncExitStack() as stack:
        origin = await stack.enter_async_context(await asyncio.start_server(fixture,LOCAL,0))
        port = origin.sockets[0].getsockname()[1]
        for allowed in (False,True):
            relay = await stack.enter_async_context(aclosing_relay('tcp',port,allowed))
            reader,writer = await asyncio.open_connection(LOCAL,await relay.start())
            try:
                if not allowed:
                    require(await reader.read(1)==b'' and relay.stats['denied']==1 and sessions==0)
                    continue
                for outbound,expected in frames:
                    writer.write(outbound)
                    await writer.drain()
                    require(await reader.readexactly(len(expected))==expected)
                writer.write_eof()
                require(await reader.read(1)==b'' and completed.is_set() and sessions==1)
                require(relay.stats['admitted']==1)
            finally:
                writer.close()
                await writer.wait_closed()
        await asyncio.gather(*tasks)
    return dict(transport='tcp',frames=len(frames),denied=1,origin_sessions=sessions)


@asynccontextmanager
async def aclosing_relay(kind,port,allowed):
    relay = Relay(kind,port,allow=[LOCAL] if allowed else [],limit=1,idle=3)
    try:
        yield relay
    finally:
        await relay.close()


class Agent(asyncio.DatagramProtocol):
    received = 0

    def connection_made(self,transport):
        self.transport = transport

    def datagram_received(self,data,peer):
        self.received += 1
        if data==GET:
            self.transport.sendto(RESPONSE,peer)


async def udp_check():
    loop = asyncio.get_running_loop()
    origin,agent = await loop.create_datagram_endpoint(Agent,local_addr=(LOCAL,0))
    try:
        port = origin.get_extra_info('sockname')[1]
        for allowed in (False,True):
            async with aclosing_relay('udp',port,allowed) as relay:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                    client.setblocking(False)
                    await loop.sock_connect(client,(LOCAL,await relay.start()))
                    await loop.sock_sendall(client,GET)
                    if allowed:
                        require(await loop.sock_recv(client,1024)==RESPONSE)
                        require(agent.received==1 and relay.stats['replies']==1)
                    else:
                        while not relay.stats['denied']:
                            await asyncio.sleep(.001)
                        require(agent.received==0 and not relay.sessions)
    finally:
        origin.close()
    return dict(transport='udp',frames=1,denied=1,origin_datagrams=agent.received)


async def demo():
    try:
        async with asyncio.timeout(8):
            return dict(passed=True,ldap=await tcp_check(LDAP),snmp=await udp_check(),
                        mqtt=await tcp_check(MQTT),visibility='transport metadata only')
    except (OSError,asyncio.IncompleteReadError):
        raise Invalid('Local infrastructure test unavailable.') from None
