"""Exercise the managed TLS relay with one-way traffic and a fresh reconnect."""
import argparse
import asyncio
import ipaddress
import json
import ssl
import time
from unittest.mock import patch

from pr0tect import live


async def exercise(seconds):
    origin = dict(host='origin.example',cert='',key='',ca='')
    ctx,_,_ = live.contexts(origin)
    async def stream(reader, writer):
        try:
            while not reader.at_eof():
                writer.write(b'.')
                await writer.drain()
                await asyncio.sleep(min(1,seconds/4))
        except OSError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(stream,'127.0.0.2',0,ssl=ctx)
    async with server:
        c = dict(name='continuity',kind='tls',host='site.example',port=10443,address='127.0.0.2',
                 upstream=server.sockets[0].getsockname()[1],identity='origin.example',allow='127.0.0.1',
                 deny='',rate=50,methods='GET',path='/',cert='',key='',ca=origin['cert'])
        with patch.object(live,'PRIVATE',(ipaddress.ip_network('127.0.0.0/8'),)):
            item = live.Listener(c,'127.0.0.1')
        trust=ssl.create_default_context(cadata=c['cert'])
        # Bind an ephemeral port so the check cannot displace another service.
        item.c['port']=0
        await item.start()
        try:
            port=item.server.sockets[0].getsockname()[1]
            start=time.monotonic()
            samples=0
            for reconnect in (False,True):
                reader,writer=await asyncio.open_connection('127.0.0.1',port,ssl=trust,server_hostname=c['host'])
                try:
                    while True:
                        if await asyncio.wait_for(reader.readexactly(1),5)!=b'.':
                            raise ValueError('Unexpected byte')
                        samples+=1
                        if reconnect or time.monotonic()-start>=seconds:
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()
            if item.counts['forwarded']!=2 or item.counts['errors']:
                raise ValueError('Check relay counters')
            return dict(scope='managed TLS loopback',seconds=round(time.monotonic()-start,2),
                        samples=samples,reconnected=True,native_rd_gateway=False,udp=False)
        finally:
            await item.stop()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds',type=int,default=310)
    args=parser.parse_args()
    if not 1<=args.seconds<=86400:
        parser.error('Choose 1–86400 seconds.')
    print(json.dumps(asyncio.run(exercise(args.seconds))))
