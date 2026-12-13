"""Real loopback TLS sessions. Each exchange needs its own authorization and audit."""
import asyncio
import sqlite3
import ssl
import unittest
from unittest.mock import patch

from capacity_lab import Client, origin
from lab_support import save
from pilot_support import Pilot
from pr0tect.__main__ import arguments
from pr0tect.certificates import LabTLS
from pr0tect.gateway import Gateway
from pr0tect.lab import HOST, ORIGIN, profile
from pr0tect.profile import Invalid
from pr0tect.rollout import Stage


class Sessions(Pilot, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        save(self.inv, profile(ORIGIN, 8443))
        tls = LabTLS(self.state, self.inv, 'origin')
        tls.refresh()
        self.starts = 0

        async def traced(reader, writer):
            self.starts += 1
            await origin(reader, writer)

        self.ca = tls.public_root
        self.backend = await asyncio.start_server(traced, '127.0.0.1', 0, ssl=tls.context)
        self.addCleanup(self.backend.close)
        self.prepare(self.backend.sockets[0].getsockname()[1])

    async def start(self, **kw):
        self.gateway = Gateway(self.state, self.inv, 'portal', self.ca, **kw)
        info = await self.gateway.start()
        self.addAsyncCleanup(self.gateway.close)
        return info

    async def connect(self, protocol='http/1.1'):
        ctx = ssl.create_default_context(cafile=self.ca)
        ctx.set_alpn_protocols([protocol])
        c = await Client.connect(self.gateway.port,ctx,protocol)
        self.addCleanup(c.writer.close)
        return c

    def requests(self):
        return [e['metadata'] for e in self.inv.events('portal')['events'] if e['kind']=='request'][::-1]

    async def closed(self, client):
        with self.assertRaises(asyncio.IncompleteReadError):
            await asyncio.wait_for(client.reader.readexactly(1), 2)

    async def test_defaults_cli_and_bounds(self):
        cmd = arguments(['serve','portal','--ca',str(self.ca)])
        self.assertEqual((cmd.connections, cmd.session_requests, cmd.event_wal), (None,1,False))
        for kw in ({'session_requests':v} for v in (0,4097,True,1.25)):
            with self.assertRaises(Invalid):
                Gateway(self.state,self.inv,'portal',self.ca,**kw)
        for kw in ({'connections':0},{'connections':201},{'connections':True},{'event_wal':1}):
            with self.assertRaises(Invalid):
                Gateway(self.state,self.inv,'portal',self.ca,**kw)
        info = await self.start()
        self.assertEqual((info['connections'],info['session_requests'],info['journal']), (32,1,'delete'))
        c = await self.connect()
        await c.request('read')
        await self.closed(c)

    async def test_reuse_separate_clients_protocols_and_retention(self):
        info = await self.start(connections=200, session_requests=4, event_wal=True)
        self.assertEqual(info['journal'], 'wal')
        self.assertEqual(self.inv._db.execute('PRAGMA synchronous').fetchone()[0],2)
        clients = [await self.connect(proto) for proto in ('http/1.1','h2')]
        for case in ('read','upload','json','read'):
            await asyncio.gather(*(c.request(case) for c in clients))
        for c in clients:
            self.assertEqual(await asyncio.wait_for(c.reader.read(), 2), b'')
        self.assertEqual(self.starts, 2)
        rows = self.requests()
        self.assertEqual(len(rows),8)
        self.assertFalse(any(r['gaps'] or r['matches'] or r['status']!=200 for r in rows))
        for key in ('http/1.1','h2'):
            self.assertEqual([x['route'] for x in rows if x['protocol']==key],
                             ['/preview','/upload','/publish','/preview'])

    async def test_queued_write_order_loss_and_recovery(self):
        await self.start(event_wal=True)
        g = self.gateway
        with patch.object(g.journal, '_commit', side_effect=sqlite3.OperationalError('full')):
            self.assertFalse(await g.record_request(dict(status=200, sequence=0)))
        with patch('pr0tect.journal.MAX_PENDING', 0):
            self.assertFalse(await g.record_request(dict(status=200, sequence=1)))
        self.assertEqual(g.journal.lost, 2)
        receipts = await asyncio.gather(*(g.record_request(dict(status=200, sequence=i+2))
                                           for i in range(75)))
        self.assertTrue(all(receipts))
        rows = self.requests()
        self.assertEqual([r['sequence'] for r in rows], list(range(2,77)))
        self.assertEqual(rows[0]['lost_events'], 2)
        self.assertEqual(sum(r['lost_events'] for r in rows), 2)
        self.assertEqual(g.journal.lost, 0)
        self.assertEqual(g.journal.inv.tenant, self.inv.tenant)

    async def test_writer_commits_after_client_cancellation(self):
        import threading
        await self.start(event_wal=True)
        g = self.gateway
        started, release = threading.Event(), threading.Event()
        commit = g.journal._commit
        def pause(*args):
            started.set()
            release.wait(3)
            commit(*args)
        with patch.object(g.journal, '_commit', side_effect=pause):
            task = asyncio.create_task(g.record_request(dict(status=200, sequence=1)))
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            release.set()
            await g.journal.draining
        self.assertEqual(self.requests()[0]['sequence'], 1)

    async def test_writer_fails_safe_for_another_workspace(self):
        from lab_support import Account
        from pr0tect.journal import RequestJournal
        other = Account(self.home/'different')
        with self.assertRaises(Invalid):
            RequestJournal(other.path, self.inv, 'portal')

    async def test_limit_recovery_and_no_idle_phantom(self):
        await self.start(connections=1,session_requests=3)
        first = await self.connect()
        await first.request('read')
        second = await self.connect()
        self.assertTrue((await second.reader.read()).startswith(b'HTTP/1.1 503'))
        first.writer.close()
        await first.writer.wait_closed()
        for _ in range(30):
            if not self.gateway.active:
                break
            await asyncio.sleep(.01)
        third = await self.connect()
        await third.request('read')
        third.writer.close()
        await third.writer.wait_closed()
        await asyncio.sleep(.05)
        self.assertEqual([r['status'] for r in self.requests()], [200,503,200])
        self.assertEqual(self.requests()[1]['gaps'], ['concurrency_limit'])
        self.assertEqual(self.starts, 2)

    async def test_close_and_recheck_authority(self):
        await self.start(session_requests=4)
        for tail, code in [(b'Host: wrong.example',421),
                           (b'Host: '+HOST.encode()+b'\r\nConnection: close',200)]:
            c = await self.connect()
            await c.request('read')
            c.writer.write(b'GET /preview HTTP/1.1\r\n'+tail+b'\r\n\r\n')
            reply = await asyncio.wait_for(c.reader.read(), 3)
            self.assertTrue(reply.startswith(f'HTTP/1.1 {code} '.encode()))
            self.assertIn(b'connection: close',reply.lower())
        self.assertEqual([r['status'] for r in self.requests()],[200,421,200,200])

    async def test_changed_trust_requires_new_handshake(self):
        await self.start(session_requests=4)
        c = await self.connect()
        await c.request('read')
        self.gateway.trust = ssl.create_default_context(cafile=self.ca)
        await c.request('read')
        self.assertEqual(self.starts,2)

    async def test_trial_promotion_rechecked_on_open_connection(self):
        from pr0tect.coverage import fingerprint
        from pr0tect.store import stamp, utcnow
        from datetime import timedelta
        await self.start(session_requests=6)
        stage = Stage(self.inv,'portal',self.trust)
        stage.monitor(self.bundle())
        self.gateway.attach(stage)
        c = await self.connect()
        await c.request('read')
        # Record the alternate method through the normal monitor. This origin
        # fixture accepts only its three literal workload requests.
        from pr0tect.transport import Message
        import h11
        response = Message(h11.Response(status_code=200,headers=[(b'content-length',b'0')]), b'')
        post = b'POST /preview HTTP/1.1\r\nHost: '+HOST.encode()+b'\r\nContent-Length: 0\r\n\r\n'
        with patch('pr0tect.gateway.forward',return_value=response):
            c.writer.write(post)
            self.assertTrue((await c.reader.readuntil(b'\r\n\r\n')).startswith(b'HTTP/1.1 200'))
        await asyncio.sleep(.02)
        until = stamp(utcnow()+timedelta(minutes=10))
        stage.promote(fingerprint([stage.summary(),until]),until)
        with patch('pr0tect.gateway.forward',side_effect=AssertionError('Denied request was sent')):
            c.writer.write(post)
            self.assertTrue((await c.reader.read()).startswith(b'HTTP/1.1 403'))
        self.assertEqual([r['mode'] for r in self.requests()],['monitor','monitor','enforce'])
