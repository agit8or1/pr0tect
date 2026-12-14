"""Transport-only rehearsal. No remote desktop endpoint, identity or UDP coverage inferred."""
import asyncio
from contextlib import AsyncExitStack
import secrets
import socket
import ssl
import tempfile

from .certificates import PEM, _issue, _read, _staged
from .profile import Invalid
from .relay import LOCAL, Relay
from .store import utcnow


def check(ok):
    if not ok:
        raise Invalid('Unexpected remote access transport result.')


def contexts():
    root = _read(_issue(utcnow(),'Temporary transport lab'))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    leaf = _issue(utcnow(),'localhost',issuer=root,hostname='localhost')
    with tempfile.TemporaryDirectory() as folder, _staged(folder,leaf) as path:
        server.load_cert_chain(path)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=root[0].public_bytes(PEM).decode())
    return server,client


async def https(seconds):
    server,client = contexts()
    loop = asyncio.get_running_loop()
    request = b'POST /fixture HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16\r\n\r\n'
    response = b'HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n'
    connections = 0
    tasks = set()

    async def fixture(reader,writer):
        nonlocal connections
        connections += 1
        task = asyncio.current_task()
        tasks.add(task)
        try:
            while await reader.readexactly(len(request))==request:
                data = await reader.readexactly(16)
                writer.write(response+data)
                await writer.drain()
        except (asyncio.IncompleteReadError,OSError):
            pass
        finally:
            writer.close()
            tasks.discard(task)

    async def cleanup():
        for task in list(tasks):
            task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)

    async with AsyncExitStack() as stack:
        stack.push_async_callback(cleanup)
        origin = await stack.enter_async_context(await asyncio.start_server(fixture,LOCAL,0,ssl=server))
        target = origin.sockets[0].getsockname()[1]
        relay = Relay('tcp',target,allow=[LOCAL],limit=2,idle=30)
        port = await relay.start()
        stack.push_async_callback(relay.close)

        async def connect():
            pair = await asyncio.open_connection(LOCAL,port,ssl=client,server_hostname='localhost')
            stack.callback(pair[1].close)
            return pair

        async def exchange(pair):
            reader,writer = pair
            nonce = secrets.token_bytes(16)
            writer.write(request+nonce)
            await writer.drain()
            check(await asyncio.wait_for(reader.readexactly(len(response)+16),4)==response+nonce)

        async def refused(source):
            reader,writer = await asyncio.open_connection(LOCAL,port,local_addr=(source,0))
            try:
                check(await asyncio.wait_for(reader.read(1),2)==b'')
            finally:
                writer.close()

        await refused('127.0.0.2')
        check(connections==0 and relay.stats['denied']==1)
        pairs = [await connect(),await connect()]
        await refused(LOCAL)
        check(relay.stats['full']==1)
        start = loop.time()
        rounds = 0
        while True:
            await asyncio.gather(*(exchange(p) for p in pairs))
            rounds += 1
            left = start+seconds-loop.time()
            if left<=0:
                break
            await asyncio.sleep(min(5,left))
        duration = loop.time()-start
        check(connections==2 and len(relay.sessions)==2 and not relay.stats['expired'])
        await relay.close()
        for reader,_ in pairs:
            try:
                check(await asyncio.wait_for(reader.read(1),2)==b'')
            except ConnectionResetError:
                pass
        check(not relay.sessions)
        await relay.start(port)
        await exchange(await connect())
        check(connections==3 and relay.stats['admitted']==3)
        return dict(transport='opaque TCP',verified_tls=True,parallel_streams=2,
                    elapsed_ms=int(duration*1000),rounds=rounds,reconnected=True,
                    source_denied=relay.stats['denied'],capacity_denied=relay.stats['full'],
                    rd_gateway='uncovered')


async def datagrams():
    loop = asyncio.get_running_loop()
    async with AsyncExitStack() as stack:
        def endpoint(source):
            sock = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            sock.setblocking(False)
            sock.bind((source,0))
            return sock
        backend,allowed,denied = endpoint(LOCAL),endpoint(LOCAL),endpoint('127.0.0.2')
        relay = Relay('udp',backend.getsockname()[1],allow=[LOCAL],limit=1,idle=.25)
        dest = (LOCAL,await relay.start())
        stack.push_async_callback(relay.close)
        await loop.sock_sendto(denied,b'denied',dest)
        for i in range(2):
            token = secrets.token_bytes(24)
            await loop.sock_sendto(allowed,token,dest)
            data,peer = await loop.sock_recvfrom(backend,64)
            check(data==token)
            await loop.sock_sendto(backend,data,peer)
            check(await loop.sock_recvfrom(allowed,64)==(token,dest))
            if not i:
                while relay.sessions:
                    await asyncio.sleep(.02)
        check(relay.stats['denied']==1 and relay.stats['expired']==1 and relay.stats['admitted']==2)
        return dict(transport='UDP',round_trips=2,expired=1,source_denied=1,rd_gateway='uncovered')


async def demo(seconds=5,udp=False):
    if type(seconds) is not int or not 1<=seconds<=3600 or type(udp) is not bool:
        raise Invalid('Choose a test duration from 1 to 3600 seconds.')
    try:
        a = await asyncio.wait_for(https(seconds),seconds+20)
        b = await asyncio.wait_for(datagrams(),5) if udp else dict(transport='untested',rd_gateway='uncovered')
    except (TimeoutError,OSError,asyncio.IncompleteReadError) as exc:
        raise Invalid('Remote access rehearsal failed.') from exc
    return dict(https=a,udp=b,authentication='unknown',desktop_inspection=False,
                native_client_verified=False,installation_authorized=False)
