"""Real TLS sockets with two loopback addresses, no connection outside the fixture."""
import asyncio
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch

from pr0tect.certificates import _issue, _read, PEM
from pr0tect.lab import echo
from pr0tect.profile import Invalid
from pr0tect.web_services import WebServices


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return str(sock.getsockname()[1])


class WebTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        now = datetime.now(timezone.utc)
        ca = _read(_issue(now, 'Test CA'))
        host = 'app.example.test'
        pem = _issue(now, host, issuer=ca, hostname=host)
        chain = self.root / 'server.pem'
        chain.write_bytes(pem)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(chain)
        self.calls = 0

        async def count(reader, writer):
            self.calls += 1
            await echo(reader, writer)

        self.origin = await asyncio.start_server(count, '127.0.0.2', 0, ssl=server)
        self.addAsyncCleanup(self.origin.wait_closed)
        self.addCleanup(self.origin.close)
        self.cfg = dict(host=host, port=str(self.origin.sockets[0].getsockname()[1]),
                        listen=free_port(), address='127.0.0.2', mode='block', profile='read',
                        ca=ca[0].public_bytes(PEM).decode(), cert=_read(pem)[0].public_bytes(PEM).decode(),
                        key=pem[pem.index(b'-----BEGIN PRIVATE KEY'):].decode())
        self.web = WebServices(self.root / 'state', '127.0.0.1')
        self.addAsyncCleanup(self.cleanup)

    async def cleanup(self):
        await self.web.close()

    def isolated(self):
        return patch('pr0tect.web_services.PRIVATE', (ipaddress.ip_network('127.0.0.2/32'),))

    async def request(self, method='GET', host=None, body=b''):
        ctx = ssl.create_default_context(cadata=self.cfg['ca'])
        reader, writer = await asyncio.open_connection('127.0.0.1', int(self.cfg['listen']),
            ssl=ctx, server_hostname=self.cfg['host'])
        writer.write((f"{method} /headers HTTP/1.1\r\nHost: {host or self.cfg['host']}\r\n"
                      f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
        result = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        return result

    async def test_restrictions(self):
        for address in ['127.0.0.2', '169.254.169.254', '8.8.8.8', 'example.org', '::1']:
            with self.assertRaises(Invalid):
                await self.web.action('test', dict(self.cfg, address=address))
        with self.isolated():
            for change in [dict(listen='8787'), dict(host='wrong.test'), dict(key=''), dict(ca='')]:
                with self.assertRaises(Invalid):
                    await self.web.action('test', dict(self.cfg, **change))
        self.assertFalse(self.web.routes)

    async def test_check_apply_enforce_restart_remove(self):
        with self.isolated():
            with self.assertRaisesRegex(Invalid, 'reach HTTPS'):
                await self.web.action('test', dict(self.cfg, port=free_port()))
            result = await self.web.action('test', self.cfg)
            self.assertFalse(self.web.routes)
            ticket = dict(id=result['ticket'])
            saved = await self.web.action('apply', ticket)
            self.assertNotIn('PRIVATE KEY', json.dumps([result, saved]))
            with self.assertRaises(Invalid):
                await self.web.action('apply', ticket)
            key = dict(id=saved['routes'][0]['id'])
            self.assertIn(b'app.example.test', await self.request())
            before = self.calls
            self.assertIn(b'403 Refused', await self.request('POST'))
            self.assertIn(b'403 Refused', await self.request(body=b'x'*65537))
            self.assertIn(b'421 Refused', await self.request(host='wrong.example.test'))
            self.assertEqual(before, self.calls)
            await self.web.action('monitor', key)
            self.assertIn(b'200 OK', await self.request('POST'))
            status = self.web.snapshot()['routes'][0]
            self.assertEqual((status['matches'], status['blocked'], status['delivered']), (3, 2, 2))
            await self.web.action('block', key)
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            self.assertIn(b'403 Refused', await self.request('POST'))
            await self.web.action('remove', key)
            await self.web.restore()
            self.assertFalse(self.web.routes)
