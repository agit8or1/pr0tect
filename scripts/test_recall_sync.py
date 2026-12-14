"""Synthetic recall lists. Real HTTPS connections stay on the loopback interface."""
import asyncio
from datetime import timedelta
import json
import os
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab_support import save
from pilot_support import Canary, Pilot
from pr0tect import offline, recall_sync as sync
from pr0tect.__main__ import arguments, execute
from pr0tect.certificates import LabTLS
from pr0tect.lab import profile
from pr0tect.profile import Invalid
from pr0tect.publisher import public
from pr0tect.store import stamp, utcnow
from test_offline import grant, install, notice, packet

URL = 'https://local.example/recalls.json'


def body(packet):
    return json.dumps(packet).encode()


class SyncChecks(Pilot, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.key = Ed25519PrivateKey.generate()
        offline.authorize(self.inv, 'vendor', 'osv', public(self.root), grant(self.root, self.key))
        install(self.inv, packet(self.key))
        self.content = offline.status(self.inv)[0]['content']
        self.clear = notice(self.root)

    def check(self, item):
        with patch('pr0tect.recall_sync._fetch', return_value=body(item)):
            return execute(arguments(['feed-sync','vendor','--url',URL]),self.inv)

    def test_repeated_list_is_idempotent_but_rollback_and_conflicts_are_rejected(self):
        self.assertEqual(self.check(self.clear)['result'], 'updated')
        self.assertEqual(self.check(self.clear)['result'], 'unchanged')
        self.assertEqual(self.check(notice(self.root, self.content))['result'], 'rejected')
        self.assertEqual(offline.status(self.inv)[0]['state'], 'current')
        current = notice(self.root, self.content, seq=2)
        self.assertFalse(self.check(current)['attention'])
        for invalid in (self.clear, notice(self.root, seq=3), notice(self.key, self.content, seq=3),
                        dict(current, signature='a'*128), packet(self.key, seq=3)):
            outcome = self.check(invalid)
            self.assertEqual((outcome['sequence'],outcome['result']), (2,'rejected'))
        self.assertEqual(offline.status(self.inv)[0]['state'], 'recalled')
        self.assertFalse(self.check(current)['attention'])
        with self.account.open() as again:
            self.assertEqual(offline.status(again)[0]['sync']['sequence'], 2)
        later = utcnow()+timedelta(minutes=11)
        self.assertTrue(offline.status(self.inv, later)[0]['sync']['attention'])

    def test_stale_lists_withdraw_but_never_imply_freshness(self):
        old = offline.issue(self.root, offline.RECALL, 'vendor', 'osv', sequence=1,
                            withdrawn=[self.content], issued=stamp(utcnow()-timedelta(days=2)))
        self.assertEqual(self.check(old)['result'],'stale')
        self.assertTrue(self.check(old)['attention'])
        self.assertEqual(offline.status(self.inv)[0]['state'], 'recalled')
        self.assertFalse(self.check(notice(self.root,self.content,seq=2))['attention'])

    def test_no_implicit_download_or_access_after_revocation(self):
        async def revoke(dest):
            with self.inv._db:
                self.inv._db.execute("UPDATE operators SET role='viewer',seed=NULL")
            return body(notice(self.root,self.content))
        with patch('pr0tect.recall_sync._fetch', side_effect=revoke) as request:
            self.assertIsNone(offline.status(self.inv)[0]['sync'])
            for invalid in ('http://local.example/list','https://user@local.example/list',
                            URL+'?a=1',URL+'#foo',URL+'/../a',URL+'%20',URL+'\n'):
                with self.assertRaises(Invalid):
                    asyncio.run(sync.once(self.inv, 'vendor', invalid))
            with self.assertRaises(Invalid):
                asyncio.run(sync.once(self.inv, 'unknown', URL))
            request.assert_not_awaited()
            for _ in range(2):
                with self.assertRaises(Invalid):
                    asyncio.run(sync.once(self.inv, 'vendor', URL))
            request.assert_awaited_once()
        self.assertEqual(offline.status(self.inv)[0]['state'], 'current')

    def test_bounded_retry_recovers_and_resets(self):
        delays, results = [], []
        async def tick(delay):
            delays.append(delay)
            if len(delays) == 8:
                raise InterruptedError
        responses = [TimeoutError()]*6+[body(self.clear), OSError()]
        with patch('pr0tect.recall_sync._fetch', side_effect=responses):
            with self.assertRaises(InterruptedError):
                asyncio.run(sync.watch(self.inv, 'vendor', URL, pause=tick,
                                       emit=lambda line, **kw: results.append(json.loads(line))))
        self.assertEqual(delays, [30,60,120,240,300,300,300,30])
        self.assertEqual(results[-2]['result'], 'updated')
        self.assertEqual(results[-1]['sequence'], 1)
        self.assertNotIn('local.example', str(results))


class SyncGateway(Canary, unittest.IsolatedAsyncioTestCase):
    async def start_server(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        save(self.inv, body(dict(json.loads(profile('localhost', 8443)), service='notices')))
        tls = LabTLS(self.state, self.inv, 'notices')
        tls.refresh()
        self.requests = []
        async def reply(reader, writer):
            try:
                self.requests.append(await reader.readuntil(b'\r\n\r\n'))
                writer.write(self.response)
                await writer.drain()
            finally:
                writer.close()
        self.reply, self.context = reply, tls.context
        self.server = await asyncio.start_server(reply, '127.0.0.1', 0, ssl=tls.context)
        self.addCleanup(self.server.close)
        self.url = 'https://localhost:%d/shared.json' % self.server.sockets[0].getsockname()[1]
        env = patch.dict(os.environ, SSL_CERT_FILE=str(tls.public_root))
        env.start()
        self.addCleanup(env.stop)

    def send(self, content):
        self.response = (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '+
                         str(len(content)).encode()+b'\r\n\r\n'+content)

    async def test_outage_then_https_recall_stops_live_trial_with_separate_writer(self):
        root, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        def signed(inv, source, kind, terms, raw):
            offline.authorize(inv, source, kind, public(root), grant(root, signer))
            install(inv, packet(signer, raw), raw)
        await self.start_server()
        with patch('pilot_support.ingest', side_effect=signed):
            await self.start_lab()
        await self.activate()
        self.send(body(notice(root)))
        content = offline.status(self.inv)[0]['content']
        results = []
        port = self.server.sockets[0].getsockname()[1]
        async def tick(delay):
            if len(results) == 1:
                self.server.close()
                await self.server.wait_closed()
            elif len(results) == 2:
                self.assertEqual((await self.call())[0], 403)
                self.send(body(notice(root,content,seq=2)))
                self.server = await asyncio.start_server(self.reply, '127.0.0.1', port, ssl=self.context)
                self.addCleanup(self.server.close)
            else:
                raise InterruptedError
        with self.account.open() as worker, self.assertRaises(InterruptedError):
            await sync.watch(worker,'vendor',self.url, pause=tick,
                             emit=lambda line, **kw: results.append(json.loads(line)))
        self.assertEqual([r['result'] for r in results],['updated','unavailable','updated'])
        self.assertEqual([r['next_check_seconds'] for r in results],[300,30,300])
        self.assertEqual((await self.call())[0], 200)
        self.assertEqual(self.stage.state['mode'],'suspended')
        self.assertEqual(len(self.requests),2)
        self.assertEqual(self.requests[0],self.requests[1])
        request = self.requests[0].decode().lower()
        self.assertTrue(request.startswith('get /shared.json http/1.1\r\n'))
        for private in ('vendor','atlas','portal','cookie','authorization',content):
            self.assertNotIn(private,request)

    async def test_no_redirects_oversized_lists_or_invalid_media(self):
        await self.start_server()
        offline.authorize(self.inv, 'vendor', 'osv', public(self.root), grant(self.root,self.publisher))
        for n, response in enumerate([
            b'HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n{}',
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 131073\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}',
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n'+b' '*(offline.MAX_PACKET+1),
        ],1):
            self.response = response
            outcome = await sync.once(self.inv, 'vendor', self.url)
            self.assertEqual(outcome['result'],'rejected')
            self.assertEqual(len(self.requests), n)
        self.assertEqual(offline.status(self.inv)[0]['recall_sequence'], 0)
