"""Real TLS sockets, local disposable origin and no external connections."""
import asyncio
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch

from pr0tect import live


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


class LiveProtection(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch.object(live,'PRIVATE',(ipaddress.ip_network('127.0.0.0/8'),)))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.routes = live.Routes('127.0.0.1',folder)
        self.addAsyncCleanup(self.routes.close)
        origin = dict(host='origin.example',cert='',key='',ca='')
        ctx,_,_ = live.contexts(origin)
        self.received = []
        async def serve(reader, writer):
            try:
                req = await reader.read(16384)
                if req:
                    self.received.append(req)
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' if req.startswith(b'GET ') else req)
                    await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(serve,'127.0.0.2',0,ssl=ctx)
        self.addCleanup(server.close)
        self.cfg = dict(name='portal',kind='https',host='app.example',port=free_port(),address='127.0.0.2',
            upstream=server.sockets[0].getsockname()[1],identity='origin.example',allow='127.0.0.1',
            deny='',rate=50,methods='GET HEAD',path='/health',cert='',key='',ca=origin['cert'])

    async def request(self, action, **data):
        return await self.routes.request(action,json.dumps(data).encode())

    async def enable(self):
        review = await self.request('test',**self.cfg)
        self.assertIn('ticket',review,review.get('error'))
        self.assertFalse(self.routes.items)
        result = await self.request('enable',ticket=review['ticket'])
        self.assertNotIn('error',result)
        self.assertIn('error',await self.request('enable',ticket=review['ticket']))
        self.assertNotIn('PRIVATE KEY',json.dumps(result))
        cert = await self.request('certificate',name='portal')
        self.trust = ssl.create_default_context(cadata=cert['pem'])
        self.received.clear()

    async def send(self, data):
        reader, writer = await asyncio.open_connection('127.0.0.1',self.cfg['port'],ssl=self.trust,
                                                       server_hostname='app.example')
        try:
            writer.write(data)
            await writer.drain()
            return await asyncio.wait_for(reader.read(16384),3)
        finally:
            writer.close()

    async def test_forward_block_and_restart(self):
        await self.enable()
        request = b'GET /home HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-For: spoofed\r\n\r\n'
        self.assertIn(b'200 OK',await self.send(request))
        self.assertNotIn(b'spoofed',self.received[0])
        for old,new in [(b'GET',b'DELETE'),(b'/home',b'/../'),(b'app.example',b'wrong.example')]:
            self.assertIn(b'HTTP/1.1 4',await self.send(request.replace(old,new)))
        self.assertEqual(len(self.received),1)
        self.assertEqual(self.routes.snapshot()['services'][0]['counts']['blocked'],3)
        await self.routes.close()
        restored = live.Routes(self.routes.bind,self.routes.folder)
        self.addAsyncCleanup(restored.close)
        await restored.restore()
        self.assertIn(b'200 OK',await self.send(request))
        self.assertIn('error',await restored.request('remove',b'{"name":"portal"}'))
        await restored.request('stop',b'{"name":"portal"}')
        await restored.restore()
        self.assertFalse(restored.snapshot()['services'][0]['running'])
        await restored.request('remove',b'{"name":"portal"}')
        self.assertFalse(restored.items)

    async def test_edit_stopped_only_and_keep_key(self):
        await self.enable()
        self.assertIn('error',await self.request('revise',**self.cfg))
        await self.request('stop', name='portal')
        change = dict(self.cfg,methods='GET',ca='')
        review = await self.request('revise',**change)
        self.assertIn('ticket',review)
        await self.request('enable',ticket=review['ticket'])
        self.assertIn(b'200',await self.send(b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'))
        self.assertIn(b'403',await self.send(b'HEAD / HTTP/1.1\r\nHost: app.example\r\n\r\n'))

    async def test_relay(self):
        self.cfg['kind']='tls'
        await self.enable()
        self.assertEqual(await self.send(b'hello'),b'hello')

    async def test_rate_and_deny(self):
        self.cfg['rate']=1
        await self.enable()
        req = b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'
        self.assertIn(b'200',await self.send(req))
        self.assertIn(b'403',await self.send(req))
        self.assertEqual(len(self.received),1)
        self.cfg['deny']='127.0.0.1'
        self.assertFalse(live.Listener(self.cfg,'127.0.0.1').admit('127.0.0.1'))

    async def test_reject_invalid_destinations_and_trust(self):
        for change in (dict(address='127.0.0.1'),dict(address='203.0.113.5'),dict(port=8787),
                       dict(allow=''),dict(ca=''),dict(identity='wrong.example'),dict(key='bad')):
            self.assertIn('error',await self.request('test',**dict(self.cfg,**change)))
        self.assertFalse(self.routes.items)
        self.assertFalse(self.received)
