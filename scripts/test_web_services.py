"""Real TLS sockets with two loopback addresses, no connection outside the fixture."""
import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.serialization import (BestAvailableEncryption, NoEncryption, PrivateFormat, load_pem_private_key)

from pr0tect import web_backup, web_renew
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
        self.issuer = ca = _read(_issue(now, 'Test CA'))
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
        await asyncio.wait_for(self.web.close(), 10)

    def isolated(self):
        return patch('pr0tect.web_services.PRIVATE', (ipaddress.ip_network('127.0.0.2/32'),))

    async def request(self, method='GET', host=None, body=b'', path='/headers', headers='', cfg=None):
        cfg = cfg or self.cfg
        ctx = ssl.create_default_context(cadata=cfg['ca'])
        reader, writer = await asyncio.open_connection('127.0.0.1', int(cfg['listen']),
            ssl=ctx, server_hostname=cfg['host'])
        writer.write((f"{method} {path} HTTP/1.1\r\nHost: {host or cfg['host']}\r\n"
                      f"{headers}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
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

    async def test_new_identity_upload_fields_reject_mixed_files_before_connection(self):
        with self.isolated():
            other = self.replacement('unused')
            private = load_pem_private_key(self.cfg['key'].encode(), password=None)
            encrypted = private.private_bytes(PEM, PrivateFormat.PKCS8,
                                              BestAvailableEncryption(b'isolated-fixture')).decode()
            cases = [
                ('cert', self.cfg['cert'] + self.cfg['key']),
                ('cert', 'not a certificate'),
                ('cert', self.cfg['cert'] * 17),
                ('cert', self.cfg['ca'] + self.cfg['cert']),  # wrong first certificate
                ('key', self.cfg['cert']),
                ('key', self.cfg['key'] + self.cfg['cert']),
                ('key', encrypted),
                ('key', other['key']),
                ('key', self.cfg['key'] + self.cfg['key']),
                ('ca', self.cfg['cert']),
                ('ca', self.cfg['ca'] + self.cfg['key']),
                ('ca', self.cfg['ca'] * 17),
            ]
            for case, (name, value) in enumerate(cases):
                # A chain with the wrong first cert is reported as a key mismatch.
                expected = 'key' if value == self.cfg['ca'] + self.cfg['cert'] and name == 'cert' else name
                before = self.calls
                with self.subTest(field=name, case=case):
                    with self.assertRaises(Invalid) as error:
                        await self.web.action('test', dict(self.cfg, **{name: value}))
                    self.assertEqual(error.exception.field, expected)
                    self.assertNotIn('-----BEGIN', str(error.exception))
                    self.assertEqual(self.calls, before)
                    self.assertFalse(self.web.pending)
                    self.assertFalse(self.web.routes)
                    self.assertEqual(self.web.db.execute('SELECT COUNT(*) FROM routes').fetchone()[0], 0)
            # Standard PEM encodings and a leaf-first chain work after correction.
            standard = private.private_bytes(PEM, PrivateFormat.TraditionalOpenSSL,
                                              NoEncryption()).decode()
            result = await self.web.action('test', dict(self.cfg, cert=self.cfg['cert']+self.cfg['ca'], key=standard))
            self.assertEqual(result['review']['checked'], 200)
            self.assertNotIn('-----BEGIN', json.dumps(result))
            active = await self.web.action('apply', dict(id=result['ticket']))
            identity = active['routes'][0]['id']
            self.assertIn(b'200 OK', await self.request())
            self.assertIn(b'403 Refused', await self.request('POST'))
            self.assertEqual(active['routes'][0]['mode'], 'block')
            self.assertIn(identity, self.web.routes)

    async def test_legacy_saved_identity_can_restore_and_replace_safely(self):
        with self.isolated():
            # A previous build accepted a combined chain/key file. Do not
            # silently stop it during an update, but refuse new combined inputs.
            legacy = dict(self.cfg, cert=self.cfg['cert']+self.cfg['key'],
                          ca=self.cfg['ca']+self.cfg['key'])
            identity = '1234567890abcdef12345678'
            with self.web.db:
                self.web.db.execute('INSERT INTO routes VALUES (?,?)', (identity, json.dumps(legacy)))
            await self.web.restore()
            self.assertIn(b'200 OK', await self.request())
            self.assertIn(b'403 Refused', await self.request('POST'))
            replacement = self.replacement(identity)
            before = await self.presented()
            for field, value in [('cert', replacement['cert']+replacement['key']),
                                 ('key', self.cfg['key'])]:
                with self.assertRaises(Invalid) as error:
                    await self.web.action('replace', dict(replacement, **{field: value}))
                self.assertEqual(error.exception.field, field)
                self.assertEqual(before, await self.presented())
                self.assertEqual(json.loads(self.web.db.execute('SELECT config FROM routes WHERE id=?',
                                                                (identity,)).fetchone()[0]), legacy)
            await self.web.action('replace', replacement)
            self.assertEqual(await self.presented(), ssl.PEM_cert_to_DER_cert(replacement['cert']))
            self.assertIn(b'403 Refused', await self.request('POST'))

    async def test_review_checks_port_without_listening_or_probing_on_conflict(self):
        with self.isolated():
            occupied = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with occupied:
                calls = self.calls
                with self.assertRaisesRegex(Invalid, 'Gateway port unavailable') as error:
                    await self.web.action('test', self.cfg)
                self.assertEqual(error.exception.field, 'listen')
                self.assertEqual(self.calls, calls)
                self.assertFalse(self.web.pending)
            result = await self.web.action('test', self.cfg)
            self.assertEqual(self.calls, calls + 1)
            self.assertEqual(result['review']['checked'], 200)
            self.assertFalse(result['review']['running'])
            self.assertFalse(self.web.routes)
            self.assertEqual(self.web.db.execute('SELECT COUNT(*) FROM routes').fetchone()[0], 0)
            with self.assertRaises(OSError):
                await self.request()
            key = dict(id=result['ticket'])
            # Another process can bind after a successful check.
            occupied = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with occupied:
                with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                    await self.web.action('apply', key)
                self.assertFalse(self.web.routes)
                self.assertFalse(self.web.pending)
            followup = await self.web.action('test', self.cfg)
            await self.web.action('apply', dict(id=followup['ticket']))
            self.assertIn(b'200 OK', await self.request())

    async def test_cancel_review_releases_slots_and_expiry_is_enforced(self):
        with self.isolated():
            tickets = []
            for _ in range(8):
                review = await self.web.action('test', self.cfg)
                tickets.append(review['ticket'])
            self.assertEqual(len(self.web.pending), 8)
            with self.assertRaisesRegex(Invalid, 'review limit'):
                await self.web.action('test', self.cfg)
            key = dict(id=tickets.pop())
            calls = self.calls
            # Cancellation is allowed even during a staged software switch.
            self.assertEqual(await self.web.action('cancel', key, staged=lambda: True), dict(cancelled=True))
            self.assertEqual(await self.web.action('cancel', key), dict(cancelled=True))
            with self.assertRaisesRegex(Invalid, 'Review expired'):
                await self.web.action('apply', key)
            self.assertEqual(self.calls, calls)
            self.assertEqual(len(self.web.pending), 7)
            replenished = await self.web.action('test', self.cfg)
            # Simulate a delayed timer: explicit expiry must still reject apply.
            pending = replenished['ticket']
            route, _ = self.web.pending[pending]
            self.web.pending[pending] = (route, time.monotonic() - 1)
            calls = self.calls
            with self.assertRaisesRegex(Invalid, 'Review expired'):
                await self.web.action('apply', dict(id=pending))
            self.assertEqual(self.calls, calls)
            # Expired entries also cannot hold all review slots.
            refill = await self.web.action('test', self.cfg)
            tickets.append(refill['ticket'])
            self.assertEqual(len(self.web.pending), 8)
            expired = tickets.pop(0)
            route, _ = self.web.pending[expired]
            self.web.pending[expired] = (route, time.monotonic() - 1)
            next_review = await self.web.action('test', self.cfg)
            self.assertNotIn(expired, self.web.pending)
            for ticket in (*tickets, next_review['ticket']):
                await self.web.action('cancel', dict(id=ticket))
            self.assertFalse(self.web.pending)
            self.assertFalse(self.web.routes)
            self.assertEqual(self.web.db.execute('SELECT COUNT(*) FROM routes').fetchone()[0], 0)
            active = await self.web.action('test', self.cfg)
            saved = await self.web.action('apply', dict(id=active['ticket']))
            with self.assertRaises(Invalid):
                await self.web.action('cancel', dict(id=saved['routes'][0]['id']))
            self.assertIn(b'403 Refused', await self.request('POST'))

    async def test_check_apply_enforce_restart_remove(self):
        with self.isolated():
            with self.assertRaisesRegex(Invalid, 'reach HTTPS'):
                await self.web.action('test', dict(self.cfg, port=free_port()))
            result = await self.web.action('test', self.cfg)
            self.assertFalse(self.web.routes)
            ticket = dict(id=result['ticket'])
            saved = await self.web.action('apply', ticket)
            self.assertNotIn('PRIVATE KEY', json.dumps([result, saved]))
            started = saved['routes'][0]
            self.assertEqual(started['received'], 0)
            self.assertTrue(started['instance'])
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
            self.assertEqual(status['received'], 4)  # wrong-host request is rejected before policy
            self.assertEqual(status['instance'], started['instance'])
            await self.web.action('block', key)
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            restarted = self.web.snapshot()['routes'][0]
            for field in ('last', 'checked', 'checked_at'):
                self.assertIsNone(restarted[field])
            self.assertEqual(restarted['delivered'], 0)
            self.assertEqual(restarted['received'], 0)
            self.assertNotEqual(restarted['instance'], started['instance'])
            self.assertIn(b'403 Refused', await self.request('POST'))
            await self.web.action('remove', key)
            await self.web.restore()
            self.assertFalse(self.web.routes)

    async def restart_origin(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.root / 'server.pem')

        async def count(reader, writer):
            self.calls += 1
            await echo(reader, writer)

        self.origin = await asyncio.start_server(count, '127.0.0.2', int(self.cfg['port']), ssl=ctx)
        self.addAsyncCleanup(self.origin.wait_closed)
        self.addCleanup(self.origin.close)

    async def test_literal_health_path_recovery_and_compatibility(self):
        with self.isolated():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.root/'server.pem')
            requests = []
            root_healthy = False

            async def health_origin(reader, writer):
                try:
                    raw = await reader.readuntil(b'\r\n\r\n')
                    line = raw.split(b'\r\n', 1)[0]
                    requests.append((line, raw.lower()))
                    method, path, _ = line.split()
                    okay = method != b'HEAD' or path in (b'/ready', b'/status') or (
                        path == b'/' and root_healthy)
                    status = b'200 OK' if okay else b'503 Unavailable'
                    writer.write(b'HTTP/1.1 '+status+b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                finally:
                    writer.close()

            server = await asyncio.start_server(health_origin, self.cfg['address'], 0, ssl=ctx)
            async with server:
                cfg = dict(self.cfg, port=str(server.sockets[0].getsockname()[1]))
                for bad in ('', 'https://example.test/health', '//host/health', '/ready?token=fixture',
                            '/ready#anchor', '/a/../ready', '/%2e%2e', '/a\r\nHost: other', '/é', 7):
                    with self.subTest(path=bad), self.assertRaises(Invalid) as error:
                        await self.web.action('test', dict(cfg, probe_path=bad))
                    self.assertEqual(error.exception.field, 'probe_path')
                self.assertEqual(requests, [])
                with self.assertRaisesRegex(Invalid, 'HTTP 503') as error:
                    await self.web.action('test', cfg)
                self.assertEqual(error.exception.field, 'probe_path')
                self.assertEqual(requests[-1][0], b'HEAD / HTTP/1.1')
                self.assertFalse(self.web.pending)
                review = await self.web.action('test', dict(cfg, probe_path='/ready'))
                self.assertEqual(review['review']['probe_path'], '/ready')
                state = await self.web.action('apply', dict(id=review['ticket']))
                key = state['routes'][0]['id']
                identity = dict(id=key)
                self.assertEqual(state['routes'][0]['probe_path'], '/ready')
                self.assertTrue(self.web.requires_probe_path())
                self.assertEqual(state['routes'][0]['received'], 0)
                self.assertIn(b'200 OK', await self.request(path='/client/test', cfg=cfg))
                self.assertEqual(requests[-1][0], b'GET /client/test HTTP/1.1')
                self.assertIn(b'403 Refused', await self.request('POST', cfg=cfg))
                self.assertEqual(requests[-1][0], b'GET /client/test HTTP/1.1')
                await self.web.check_health(due=0)
                self.assertEqual(requests[-1][0], b'HEAD /ready HTTP/1.1')
                self.assertEqual(self.web.snapshot()['routes'][0]['received'], 2)
                self.assertEqual(self.web.snapshot()['routes'][0]['blocked'], 1)
                await self.web.action('pause', identity)
                original = self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]
                change = dict(identity, address=cfg['address'], port=cfg['port'])
                with self.assertRaisesRegex(Invalid, 'HTTP 503'):
                    await self.web.action('destination', dict(change, probe_path='/'))
                with self.assertRaisesRegex(Invalid, 'software change is staged'):
                    await self.web.action('destination', dict(change, probe_path='/status'), staged=lambda: True)
                self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)
                self.assertEqual(self.web.snapshot()['paused'][key]['probe_path'], '/ready')
                with self.web.db:
                    self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                        "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
                with self.assertRaises(Invalid):
                    await self.web.action('destination', dict(change, probe_path='/status'))
                self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)
                with self.web.db:
                    self.web.db.execute('DROP TRIGGER reject_update')
                saved = await self.web.action('destination', dict(change, probe_path='/status'))
                self.assertEqual(saved['paused'][key]['probe_path'], '/status')
                self.assertFalse(self.web.routes)
                with self.assertRaises(OSError):
                    await self.request(cfg=cfg)
                archive, secret, target = self.root/'custom.enc', self.root/'key', self.root/'offline'
                web_backup.write_new(secret, b'x'*32)
                self.assertEqual(web_backup.save(self.root/'state', secret, archive), 1)
                self.assertEqual(web_backup.restore(archive, secret, target), 1)
                await self.web.close()
                self.web = WebServices(target, '127.0.0.1')
                await self.web.restore()
                self.assertEqual(self.web.snapshot()['paused'][key]['probe_path'], '/status')
                self.assertTrue(self.web.requires_probe_path())
                await self.web.action('resume', identity)
                self.assertEqual(requests[-1][0], b'HEAD /status HTTP/1.1')
                self.assertIn(b'403 Refused', await self.request('POST', cfg=cfg))
                await self.web.action('pause', identity)
                root_healthy = True
                await self.web.action('destination', dict(change, probe_path='/'))
                self.assertFalse(self.web.requires_probe_path())
                self.assertNotIn('probe_path', json.loads(self.web.db.execute(
                    'SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]))
                await self.web.action('resume', identity)
                self.assertEqual(requests[-1][0], b'HEAD / HTTP/1.1')
                for line, raw in requests:
                    if line.startswith(b'HEAD '):
                        self.assertNotIn(b'authorization:', raw)
                        self.assertNotIn(b'cookie:', raw)
                        self.assertIn(b'host: '+cfg['host'].encode(), raw)

    async def test_automatic_destination_check_and_recovery(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            saved = await self.web.action('apply', dict(id=review['ticket']))
            key = dict(id=saved['routes'][0]['id'])
            route = self.web.routes[key['id']]
            self.assertEqual(route.status()['check_state'], 'responding')
            calls = self.calls
            # A recent activation check is not repeated immediately.
            await self.web.check_health()
            self.assertEqual(self.calls, calls)
            self.origin.close()
            await self.origin.wait_closed()
            route.checked_monotonic -= 181
            self.assertEqual(route.status()['check_state'], 'stale')
            self.web.health_watcher = asyncio.create_task(self.web.watch_health(0.01))
            async with asyncio.timeout(3):
                while route.status()['check_state'] != 'failed':
                    await asyncio.sleep(0.01)
            failed = route.status()
            self.assertIn('Connection refused', failed['check_error'])
            self.assertIsNone(failed['checked'])
            self.assertTrue(failed['running'])
            self.assertEqual(failed['mode'], 'block')
            await self.restart_origin()
            route.checked_monotonic -= 61
            async with asyncio.timeout(3):
                while route.status()['check_state'] != 'responding':
                    await asyncio.sleep(0.01)
            recovered = route.status()
            self.assertEqual(recovered['checked'], 200)
            self.assertFalse(recovered['check_error'])
            for field in ('received', 'matches', 'blocked', 'errors', 'delivered'):
                self.assertEqual(recovered[field], 0)
            self.assertIsNone(recovered['last'])
            self.assertIn(b'403 Refused', await self.request('POST'))
            self.assertIn(b'200 OK', await self.request())
            await self.web.action('pause', key)
            calls = self.calls
            await self.web.check_health(due=0)
            self.assertEqual(self.calls, calls)
            self.assertIn(key['id'], self.web.snapshot()['paused'])
            await self.web.action('resume', key)
            resumed = self.web.routes[key['id']].status()
            self.assertEqual(resumed['check_state'], 'responding')
            self.assertEqual(resumed['received'], 0)
            self.assertNotEqual(resumed['instance'], recovered['instance'])

    async def test_health_check_cancelled_by_pause(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            saved = await self.web.action('apply', dict(id=review['ticket']))
            key = dict(id=saved['routes'][0]['id'])
            route = self.web.routes[key['id']]
            entered, cancelled = asyncio.Event(), asyncio.Event()

            async def pending_probe():
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

            before = route.checked_at
            with patch.object(route, 'probe', pending_probe):
                check = asyncio.create_task(self.web.check_health(due=0))
                try:
                    await asyncio.wait_for(entered.wait(), 3)
                    await asyncio.wait_for(self.web.action('pause', key), 3)
                    await asyncio.wait_for(check, 3)
                    self.assertTrue(cancelled.is_set())
                    self.assertEqual(route.checked_at, before)
                    self.assertIsNone(route.health_task)
                    self.assertFalse(route.running())
                finally:
                    check.cancel()
                    await asyncio.gather(check, return_exceptions=True)
            self.assertIn(key['id'], self.web.paused)

    async def test_health_concurrency_does_not_hold_listener_or_edit_lock(self):
        with self.isolated(), ExitStack() as stack:
            plain = await self.plain_origin()
            listeners = []
            for _ in range(5):
                cfg = dict(plain, listen=free_port())
                review = await self.web.action('test', cfg)
                saved = await self.web.action('apply', dict(id=review['ticket']))
                key = saved['routes'][-1]['id']
                listeners.append((key, cfg, self.web.routes[key]))
            entered, release = asyncio.Event(), asyncio.Event()
            active = peak = started = 0

            async def pending_probe():
                nonlocal active, peak, started
                active += 1
                started += 1
                peak = max(peak, active)
                if active == 4:
                    entered.set()
                try:
                    await release.wait()
                    return 200
                finally:
                    active -= 1

            for _, _, route in listeners:
                stack.enter_context(patch.object(route, 'probe', pending_probe))
            checks = asyncio.create_task(self.web.check_health(due=0))
            try:
                await asyncio.wait_for(entered.wait(), 3)
                self.assertEqual(peak, 4)
                # Four outstanding probes consume all probe slots, not the
                # listener's client slots or the configuration edit lock.
                t0 = time.perf_counter()
                self.assertIn(b'200 OK', await self.plain_request(listeners[0][1]))
                self.assertIn(b'403 Refused', await self.plain_request(listeners[0][1], 'POST'))
                elapsed = (time.perf_counter() - t0) * 1000
                await asyncio.wait_for(self.web.action('pause', dict(id=listeners[-1][0])), 3)
                self.assertEqual(started, 4)
                self.assertIn(listeners[-1][0], self.web.paused)
                release.set()
                await asyncio.wait_for(checks, 3)
                self.assertEqual(active, 0)
                self.assertEqual(peak, 4)
                self.assertEqual(started, 4)
                for i, (_, _, route) in enumerate(listeners[:-1]):
                    status = route.status()
                    self.assertEqual(status['check_state'], 'responding')
                    self.assertEqual(status['delivered'], int(i == 0))
                    self.assertEqual(status['blocked'], int(i == 0))
                    self.assertEqual(status['errors'], 0)
                print('WEB_HEALTH_SMOKE', json.dumps(dict(probe_peak=peak, queued_cancelled=1,
                    client_responses=2, client_errors=0, client_ms=round(elapsed, 3))))
            finally:
                checks.cancel()
                await asyncio.gather(checks, return_exceptions=True)


    async def test_resume_saved_route_after_port_conflict(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with conflict:
                await self.web.restore()
                self.assertIn(self.cfg['host'], self.web.failed[key])
                with self.assertRaisesRegex(Invalid, 'reserved by a saved service'):
                    await self.web.action('test', self.cfg)
                with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                    await self.web.action('retry', dict(id=key))
                self.assertFalse(self.web.routes)
                self.assertNotIn('PRIVATE KEY', json.dumps(self.web.snapshot()))
            restarted = await self.web.action('retry', dict(id=key))
            self.assertEqual(restarted['failed'], {})
            self.assertEqual(len(restarted['routes']), 1)
            route = restarted['routes'][0]
            self.assertEqual((route['id'], route['mode'], route['checked']), (key, 'block', 200))
            self.assertIsNone(route['last'])
            with self.assertRaises(Invalid):
                await self.web.action('retry', dict(id=key))
            self.assertIn(b'403 Refused', await self.request('POST'))

    async def test_move_paused_destination_keeps_policy_and_old_config_on_failure(self):
        with self.isolated():
            result = await self.web.action('test', dict(self.cfg, screen='basic-v1'))
            state = await self.web.action('apply', dict(id=result['ticket']))
            key = state['routes'][0]['id']
            identity = dict(id=key)
            original = self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]
            change = dict(id=key, address=self.cfg['address'], port=free_port())
            with self.assertRaisesRegex(Invalid, 'Pause'):
                await self.web.action('destination', change)
            self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)
            await self.web.action('pause', identity)
            original = self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]
            with self.assertRaisesRegex(Invalid, 'software change is staged'):
                await self.web.action('destination', change, staged=lambda: True)
            with self.assertRaisesRegex(Invalid, 'Could not reach'):
                await self.web.action('destination', change)
            with self.assertRaises(Invalid):
                await self.web.action('destination', dict(change, address='127.0.0.1'))
            self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)

            # A separate TLS origin with the same website identity.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.root / 'server.pem')
            calls = 0
            async def replacement(reader, writer):
                nonlocal calls
                calls += 1
                await echo(reader, writer)

            second = await asyncio.start_server(replacement, '127.0.0.2', 0, ssl=context)
            async with second:
                change['port'] = str(second.sockets[0].getsockname()[1])
                with self.web.db:
                    self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                        "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
                with self.assertRaisesRegex(Invalid, 'Could not save'):
                    await self.web.action('destination', change)
                self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)
                self.assertEqual(self.web.snapshot()['paused'][key]['port'], self.cfg['port'])
                with self.web.db:
                    self.web.db.execute('DROP TRIGGER reject_update')
                saved = await self.web.action('destination', change)
                self.assertFalse(saved['routes'])
                self.assertEqual(saved['paused'][key]['port'], change['port'])
                self.assertEqual(saved['paused'][key]['destination_status'], 200)
                self.assertNotIn('PRIVATE KEY', json.dumps(saved))
                persisted = json.loads(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0])
                self.assertEqual(persisted, dict(json.loads(original), port=change['port']))
                with self.assertRaises(OSError):
                    await self.request()
                await self.web.close()
                self.web = WebServices(self.root / 'state', '127.0.0.1')
                await self.web.restore()
                self.assertEqual(self.web.snapshot()['paused'][key]['port'], change['port'])
                await self.web.action('resume', identity)
                route = self.web.routes[key]
                self.assertEqual(route.cfg['mode'], 'block')
                self.assertEqual(route.cfg['screen'], 'basic-v1')
                old_calls = self.calls
                before = calls
                self.assertIn(b'200 OK', await self.request())
                self.assertIn(b'403 Refused', await self.request('POST'))
                self.assertEqual(self.calls, old_calls)
                self.assertEqual(calls, before+1)

    async def test_rotate_paused_destination_issuer_and_recover(self):
        with self.isolated():
            review = await self.web.action('test', dict(self.cfg, mode='monitor', screen='basic-v1'))
            active = await self.web.action('apply', dict(id=review['ticket']))
            identity = dict(id=active['routes'][0]['id'])
            key = identity['id']
            await self.web.action('add-rule', dict(identity, method='GET', path='/maintenance',
                                  kind='request', field=''))
            await self.web.action('block', identity)
            await self.web.action('pause', identity)
            def raw():
                return self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]
            original = raw()
            now = datetime.now(timezone.utc)
            issuer = _read(_issue(now, 'Replacement fixture CA'))
            new_ca = issuer[0].public_bytes(PEM).decode()
            host = self.cfg['host']
            calls = 0

            async def alternate(reader, writer):
                nonlocal calls
                calls += 1
                await echo(reader, writer)

            async def new_origin(name):
                pem = _issue(now, name, issuer=issuer, hostname=name)
                chain = self.root / (name + '.pem')
                chain.write_bytes(pem)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(chain)
                return await asyncio.start_server(alternate, '127.0.0.2', 0, ssl=context)

            second = await new_origin(host)
            wrong_name = await new_origin('wrong.example.test')
            async with second, wrong_name:
                change = dict(identity, address=self.cfg['address'],
                              port=str(second.sockets[0].getsockname()[1]))
                # Neither the old CA nor public system CA store trusts this private issuer.
                for choice in ({}, dict(trust='system', ca=''),
                               dict(trust='replace', ca=self.cfg['ca'])):
                    with self.assertRaisesRegex(Invalid, 'Server identity failed'):
                        await self.web.action('destination', dict(change, **choice))
                    self.assertEqual(raw(), original)
                for choice in (dict(trust='insecure', ca=''), dict(trust='replace', ca=''),
                               dict(trust='replace', ca=self.cfg['cert']),
                               dict(trust='replace', ca=new_ca+self.cfg['key']),
                               dict(trust='replace', ca=new_ca+'extra'),
                               dict(trust='system', ca=new_ca), dict(trust='keep', ca=new_ca)):
                    with self.assertRaises(Invalid):
                        await self.web.action('destination', dict(change, **choice))
                    self.assertEqual(raw(), original)
                rotated = dict(change, trust='replace', ca=new_ca)
                with self.assertRaisesRegex(Invalid, 'Server identity failed'):
                    await self.web.action('destination', dict(rotated,
                        port=str(wrong_name.sockets[0].getsockname()[1])))
                self.assertEqual(raw(), original)
                with self.web.db:
                    self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                        "BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END")
                with self.assertRaisesRegex(Invalid, 'Could not save'):
                    await self.web.action('destination', rotated)
                self.assertEqual(raw(), original)
                with self.web.db:
                    self.web.db.execute('DROP TRIGGER reject_update')
                saved = await self.web.action('destination', rotated)
                self.assertFalse(saved['routes'])
                self.assertEqual(saved['paused'][key]['origin_trust'], 'private')
                self.assertEqual(saved['paused'][key]['destination_status'], 200)
                self.assertNotIn('BEGIN CERTIFICATE', json.dumps(saved))
                self.assertNotIn('PRIVATE KEY', json.dumps(saved))
                self.assertEqual(json.loads(raw()), dict(json.loads(original),
                                 port=change['port'], ca=new_ca))
                with self.assertRaises(OSError):
                    await self.request()
                archive, secret, target = self.root/'rotated.enc', self.root/'key', self.root/'offline'
                web_backup.write_new(secret, b'x'*32)
                self.assertEqual(web_backup.save(self.root/'state', secret, archive), 1)
                self.assertEqual(web_backup.restore(archive, secret, target), 1)
                await self.web.close()
                self.web = WebServices(target, '127.0.0.1')
                before = calls
                await self.web.restore()
                self.assertEqual(calls, before)
                self.assertFalse(self.web.routes)
                self.assertEqual(self.web.snapshot()['paused'][key]['origin_trust'], 'private')
                self.assertEqual(json.loads(raw())['ca'], new_ca)
                with self.assertRaises(OSError):
                    await self.request()
                await self.web.action('resume', identity)
                self.assertEqual(self.web.routes[key].cfg['screen'], 'basic-v1')
                self.assertEqual(self.web.snapshot()['routes'][0]['origin_trust'], 'private')
                # Client-facing trust is still the old CA, irrespective of the new origin CA.
                before = calls
                self.assertIn(b'200 OK', await self.request())
                self.assertIn(b'403 Refused', await self.request('POST'))
                self.assertIn(b'403 Refused', await self.request(path='/maintenance'))
                self.assertEqual(calls, before+1)
                # A disposable system trust-store fixture: no real public CA or
                # host trust store modifications, and hostname checks still apply.
                await self.web.action('pause', identity)
                store = self.root/'system-ca.pem'
                store.write_text(new_ca)
                empty = self.root/'empty-ca-dir'
                empty.mkdir()
                with patch.dict('os.environ', dict(SSL_CERT_FILE=str(store), SSL_CERT_DIR=str(empty))):
                    saved = await self.web.action('destination', dict(change, trust='system', ca=''))
                    self.assertEqual(saved['paused'][key]['origin_trust'], 'system')
                    self.assertEqual(json.loads(raw())['ca'], '')
                    await self.web.action('resume', identity)
                    self.assertEqual(self.web.snapshot()['routes'][0]['origin_trust'], 'system')
                    self.assertIn(b'200 OK', await self.request())
                    self.assertIn(b'403 Refused', await self.request('POST'))

    async def test_move_paused_listener_port_preserves_recovery_and_rejects_conflicts(self):
        with self.isolated():
            review = await self.web.action('test', dict(self.cfg, screen='basic-v1'))
            state = await self.web.action('apply', dict(id=review['ticket']))
            key = state['routes'][0]['id']
            other_cfg = dict(self.cfg, mode='monitor', listen=free_port())
            other = await self.web.action('test', other_cfg)
            state = await self.web.action('apply', dict(id=other['ticket']))
            other_id = next(r['id'] for r in state['routes'] if r['id'] != key)
            new = dict(id=key, listen=free_port())
            with self.assertRaisesRegex(Invalid, 'Pause'):
                await self.web.action('listener-port', new)
            await self.web.action('pause', dict(id=key))
            original = self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0]
            other_port = dict(new, listen=other_cfg['listen'])
            with self.assertRaisesRegex(Invalid, 'reserved by a saved service'):
                await self.web.action('listener-port', other_port)
            self.assertIn(b'200 OK', await self.request(cfg=other_cfg))
            await self.web.action('pause', dict(id=other_id))
            with self.assertRaisesRegex(Invalid, 'reserved by a paused service'):
                await self.web.action('listener-port', other_port)
            await self.web.action('resume', dict(id=other_id))
            with self.assertRaisesRegex(Invalid, 'software change is staged'):
                await self.web.action('listener-port', new, staged=lambda: True)
            with self.assertRaises(Invalid) as invalid:
                await self.web.action('listener-port', dict(new, listen='8787'))
            self.assertEqual(invalid.exception.field, 'listen')
            # Keep the previous port occupied while recovering the saved route.
            conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with conflict:
                with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                    await self.web.action('resume', dict(id=key))
                with self.assertRaisesRegex(Invalid, 'Gateway port unavailable') as busy:
                    await self.web.action('listener-port', dict(new, listen=self.cfg['listen']))
                self.assertEqual(busy.exception.field, 'listen')
                with self.web.db:
                    self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                        "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
                with self.assertRaisesRegex(Invalid, 'Could not save'):
                    await self.web.action('listener-port', new)
                self.assertEqual(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0], original)
                self.assertEqual(self.web.snapshot()['paused'][key]['listen'], self.cfg['listen'])
                with self.web.db:
                    self.web.db.execute('DROP TRIGGER reject_update')
                pending = await self.web.action('test', dict(self.cfg, listen=new['listen']))
                calls = self.calls
                state = await self.web.action('listener-port', new)
                self.assertEqual(self.calls, calls)
                self.assertEqual(state['paused'][key]['listen'], new['listen'])
                with self.assertRaisesRegex(Invalid, 'reserved by a paused service'):
                    await self.web.action('apply', dict(id=pending['ticket']))
                self.assertNotIn('PRIVATE KEY', json.dumps(state))
                persisted = json.loads(self.web.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()[0])
                self.assertEqual(persisted, dict(json.loads(original), listen=new['listen']))
                moved = dict(self.cfg, listen=new['listen'])
                with self.assertRaises(OSError):
                    await self.request(cfg=moved)
                await self.web.close()
                self.web = WebServices(self.root / 'state', '127.0.0.1')
                await self.web.restore()
                self.assertEqual(self.web.snapshot()['paused'][key]['listen'], new['listen'])
                with self.assertRaises(OSError):
                    await self.request(cfg=moved)
                busy_again = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(new['listen']))
                async with busy_again:
                    with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                        await self.web.action('resume', dict(id=key))
                    self.assertIn(key, self.web.paused)
                await self.web.action('resume', dict(id=key))
                self.assertIn(b'200 OK', await self.request(cfg=moved))
                self.assertIn(b'403 Refused', await self.request('POST', cfg=moved))
                self.assertIn(b'200 OK', await self.request(cfg=other_cfg))
                self.assertEqual(self.web.routes[key].cfg['screen'], 'basic-v1')

    async def test_pause_preserves_route_and_refuses_unsafe_resume(self):
        with self.isolated():
            for paused in (True, False, 'yes'):
                with self.assertRaises(Invalid):
                    await self.web.action('test', dict(self.cfg, paused=paused))
            result = await self.web.action('test', dict(self.cfg, screen='basic-v1'))
            state = await self.web.action('apply', dict(id=result['ticket']))
            key = dict(id=state['routes'][0]['id'])
            route = self.web.routes[key['id']]
            # A failed durable write must leave the running service intact.
            with self.web.db:
                self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                    "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
            with self.assertRaisesRegex(Invalid, 'Could not save'):
                await self.web.action('pause', key)
            self.assertTrue(route.accepting)
            self.assertIn(b'200 OK', await self.request())
            with self.web.db:
                self.web.db.execute('DROP TRIGGER reject_update')
            with self.assertRaisesRegex(Invalid, 'software change is staged'):
                await self.web.action('pause', key, staged=lambda: True)
            ctx = ssl.create_default_context(cadata=self.cfg['ca'])
            reader, writer = await asyncio.open_connection('127.0.0.1', int(self.cfg['listen']),
                ssl=ctx, server_hostname=self.cfg['host'])
            try:
                async with asyncio.timeout(3):
                    while not route.tasks:
                        await asyncio.sleep(0.01)
                calls = self.calls
                state = await self.web.action('pause', key)
                self.assertEqual(await asyncio.wait_for(reader.read(), 3), b'')
                self.assertFalse(route.accepting)
                self.assertEqual(self.calls, calls)
            finally:
                writer.close()
            self.assertFalse(state['routes'])
            self.assertFalse(state['failed'])
            self.assertEqual(state['paused'][key['id']]['mode'], 'block')
            self.assertTrue(self.web.requires_pause())
            self.assertTrue(self.web.requires_screen())
            self.assertNotIn('PRIVATE KEY', json.dumps(state))
            with self.assertRaises(OSError):
                await self.request()
            with self.assertRaisesRegex(Invalid, 'reserved by a paused service'):
                await self.web.action('test', self.cfg)
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            self.assertEqual(self.calls, calls)
            self.assertIn(key['id'], self.web.snapshot()['paused'])
            change = self.replacement(key['id'])
            state = await self.web.action('replace', change)
            self.assertIn(key['id'], state['paused'])
            with self.assertRaises(OSError):
                await self.request()
            with patch('pr0tect.web_services.WebService.probe', side_effect=Invalid('Fixture destination unavailable')):
                with self.assertRaisesRegex(Invalid, 'Fixture destination unavailable'):
                    await self.web.action('resume', key)
            self.assertIn('Fixture destination unavailable', self.web.snapshot()['paused'][key['id']]['problem'])
            conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with conflict:
                with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                    await self.web.action('resume', key)
                self.assertIn(key['id'], self.web.snapshot()['paused'])
            with self.web.db:
                self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                    "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
            with self.assertRaisesRegex(Invalid, 'Could not save'):
                await self.web.action('resume', key)
            self.assertTrue(self.web.requires_pause())
            with self.assertRaises(OSError):
                await self.request()
            with self.web.db:
                self.web.db.execute('DROP TRIGGER reject_update')
            state = await self.web.action('resume', key)
            self.assertFalse(state['paused'])
            self.assertFalse(self.web.requires_pause())
            self.assertEqual(state['routes'][0]['id'], key['id'])
            self.assertEqual(state['routes'][0]['delivered'], 0)
            self.assertEqual(ssl.PEM_cert_to_DER_cert(change['cert']), await self.presented())
            before = self.calls
            self.assertIn(b'403 Refused', await self.request('POST'))
            self.assertIn(b'403 Refused', await self.request(path='/../fixture'))
            self.assertEqual(self.calls, before)
            self.assertIn(b'200 OK', await self.request())
            # Remove a paused route permanently, including its reserved port.
            await self.web.action('pause', key)
            state = await self.web.action('remove', key)
            self.assertFalse(state['paused'])
            self.assertFalse(self.web.requires_pause())

    async def test_resume_in_monitoring_is_explicit_atomic_and_durable(self):
        with self.isolated():
            review = await self.web.action('test', dict(self.cfg, mode='monitor', screen='basic-v1'))
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = dict(id=active['routes'][0]['id'])
            choice = dict(key, mode='monitor')
            await self.web.action('add-rule', dict(key, method='GET', path='/maintenance',
                                  kind='request', field=''))
            await self.web.action('sources', dict(key, sources=dict(allow=['127.0.0.1/32'],
                                  reputation=[], countries={}, allow_countries=[])))
            await self.web.action('block', key)
            with self.assertRaises(Invalid):
                await self.web.action('resume', choice)
            self.assertIn(b'403 Refused', await self.request(path='/maintenance'))
            await self.web.action('pause', key)

            def saved():
                return self.web.db.execute('SELECT config FROM routes WHERE id=?', (key['id'],)).fetchone()[0]

            original = saved()

            async def still_paused():
                self.assertEqual(saved(), original)
                self.assertEqual(self.web.snapshot()['paused'][key['id']]['mode'], 'block')
                self.assertFalse(self.web.routes)
                with self.assertRaises(OSError):
                    await self.request()

            calls = self.calls
            for value in ('block', 'MONITOR', None, True, [], {}):
                with self.assertRaises(Invalid):
                    await self.web.action('resume', dict(key, mode=value))
            with self.assertRaises(Invalid):
                await self.web.action('resume', dict(choice, unexpected=True))
            with self.assertRaisesRegex(Invalid, 'software change is staged'):
                await self.web.action('resume', choice, staged=lambda: True)
            self.assertEqual(self.calls, calls)
            await still_paused()
            with patch('pr0tect.web_services.WebService.probe', side_effect=Invalid('Fixture destination unavailable')):
                with self.assertRaisesRegex(Invalid, 'Fixture destination unavailable'):
                    await self.web.action('resume', choice)
            await still_paused()
            conflict = await asyncio.start_server(lambda _, w: w.close(), '127.0.0.1', int(self.cfg['listen']))
            async with conflict:
                with self.assertRaisesRegex(Invalid, 'Listener unavailable'):
                    await self.web.action('resume', choice)
            await still_paused()
            with self.web.db:
                self.web.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON routes "
                                    "BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END")
            with self.assertRaisesRegex(Invalid, 'Could not save'):
                await self.web.action('resume', choice)
            await still_paused()
            with self.web.db:
                self.web.db.execute('DROP TRIGGER reject_update')
            state = await self.web.action('resume', choice)
            self.assertFalse(state['paused'])
            self.assertEqual(state['routes'][0]['mode'], 'monitor')
            expected = json.loads(original)
            expected.pop('paused')
            expected['mode'] = 'monitor'
            self.assertEqual(json.loads(saved()), expected)
            self.assertEqual(state['routes'][0]['received'], 0)
            self.assertIn(b'200 OK', await self.request(path='/maintenance'))
            self.assertIn(b'200 OK', await self.request('POST'))
            row = self.web.snapshot()['routes'][0]
            self.assertEqual((row['matches'], row['blocked'], row['delivered']), (2, 0, 2))
            self.assertEqual((row['reasons']['rule'], row['reasons']['method']), (1, 1))
            self.assertEqual(ssl.PEM_cert_to_DER_cert(self.cfg['cert']), await self.presented())
            before = self.calls
            self.assertIn(b'Refused', await self.request(host='wrong.test'))
            self.assertEqual(self.calls, before)
            # The only durable change is the explicit mode and active state,
            # including when settings are restored from an encrypted backup.
            archive, secret, target = self.root / 'monitor.enc', self.root / 'key', self.root / 'offline'
            web_backup.write_new(secret, b'x'*32)
            self.assertEqual(web_backup.save(self.root / 'state', secret, archive), 1)
            self.assertEqual(web_backup.restore(archive, secret, target), 1)
            await self.web.close()
            self.web = WebServices(target, '127.0.0.1')
            await self.web.restore()
            self.assertEqual(json.loads(saved()), expected)
            self.assertIn(b'200 OK', await self.request(path='/maintenance'))
            await self.web.action('block', key)
            self.assertIn(b'403 Refused', await self.request(path='/maintenance'))
            self.assertIn(b'403 Refused', await self.request('POST'))
            self.assertIn(b'200 OK', await self.request())

    async def test_pause_and_resume_leave_other_listener_available(self):
        with self.isolated():
            first = await self.web.action('test', self.cfg)
            key = dict(id=(await self.web.action('apply', dict(id=first['ticket'])))['routes'][0]['id'])
            other_cfg = dict(self.cfg, listen=free_port(), mode='monitor')
            second = await self.web.action('test', other_cfg)
            state = await self.web.action('apply', dict(id=second['ticket']))
            other = next(r['id'] for r in state['routes'] if r['id'] != key['id'])
            started = asyncio.Event()
            continued = asyncio.Event()

            async def traffic():
                responses = 0
                for _ in range(40):
                    result = await self.request(cfg=other_cfg)
                    self.assertIn(b'200 OK', result)
                    responses += 1
                    started.set()
                    if responses == 5:
                        await continued.wait()
                return responses

            task = asyncio.create_task(traffic())
            try:
                await asyncio.wait_for(started.wait(), 5)
                start = time.perf_counter()
                state = await self.web.action('pause', key)
                pause_ms = (time.perf_counter() - start) * 1000
                self.assertIn(key['id'], state['paused'])
                self.assertIn(b'200 OK', await self.request(cfg=other_cfg))
                with self.assertRaises(OSError):
                    await self.request()
                continued.set()
                start = time.perf_counter()
                await self.web.action('resume', key)
                resume_ms = (time.perf_counter() - start) * 1000
                self.assertEqual(await asyncio.wait_for(task, 10), 40)
                self.assertIn(b'403 Refused', await self.request('POST'))
                by_id = {r['id']: r for r in self.web.snapshot()['routes']}
                self.assertEqual((by_id[other]['delivered'], by_id[other]['errors']), (41, 0))
                print('WEB_PAUSE_SMOKE ' + json.dumps(dict(other_responses=41, other_errors=0,
                    pause_ms=round(pause_ms, 3), resume_ms=round(resume_ms, 3))), flush=True)
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

    async def test_offline_recovery_preserves_paused_state(self):
        with self.isolated():
            result = await self.web.action('test', dict(self.cfg, screen='basic-v1'))
            state = await self.web.action('apply', dict(id=result['ticket']))
            key = dict(id=state['routes'][0]['id'])
            await self.web.action('pause', key)
            archive, secret, target = self.root / 'paused.enc', self.root / 'key', self.root / 'offline'
            web_backup.write_new(secret, b'x'*32)
            self.assertEqual(web_backup.save(self.root / 'state', secret, archive), 1)
            self.assertEqual(web_backup.restore(archive, secret, target), 1)
            await self.web.close()
            self.web = WebServices(target, '127.0.0.1')
            calls = self.calls
            await self.web.restore()
            self.assertFalse(self.web.routes)
            self.assertIn(key['id'], self.web.snapshot()['paused'])
            self.assertEqual(self.calls, calls)
            with self.assertRaises(OSError):
                await self.request()
            await self.web.action('resume', key)
            self.assertIn(b'403 Refused', await self.request(path='/../fixture'))

    async def test_check_failure_and_recovery_do_not_count_as_traffic(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            route = self.web.routes[key]
            with patch.object(route, 'upstream', side_effect=ConnectionRefusedError):
                with self.assertRaisesRegex(Invalid, 'Could not reach'):
                    await self.web.action('check', dict(id=key))
            self.assertIsNone(route.checked)
            self.assertIn('Could not reach', route.check_error)
            self.assertTrue(route.checked_at)
            recovered = (await self.web.action('check', dict(id=key)))['routes'][0]
            self.assertEqual((recovered['checked'], recovered['check_error']), (200, ''))
            self.assertIsNone(recovered['last'])
            self.assertFalse(any(recovered[k] for k in ('received', 'matches', 'delivered', 'blocked', 'errors')))

    def replacement(self, key):
        host = self.cfg['host']
        pem = _issue(datetime.now(timezone.utc), host, issuer=self.issuer, hostname=host)
        return dict(id=key, cert=_read(pem)[0].public_bytes(PEM).decode(),
                    key=pem[pem.index(b'-----BEGIN PRIVATE KEY'):].decode())

    async def presented(self):
        ctx = ssl.create_default_context(cadata=self.cfg['ca'])
        reader, writer = await asyncio.open_connection('127.0.0.1', int(self.cfg['listen']),
            ssl=ctx, server_hostname=self.cfg['host'])
        try:
            peer = writer.get_extra_info('ssl_object').getpeercert(binary_form=True)
            writer.write(f"GET /headers HTTP/1.1\r\nHost: {self.cfg['host']}\r\nConnection: close\r\n\r\n".encode())
            self.assertIn(b'200 OK', await asyncio.wait_for(reader.read(), 5))
            return peer
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_replace_certificate_in_place_and_restore(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            listener = self.web.routes[key].server
            self.assertIn(b'403 Refused', await self.request('POST'))
            old = await self.presented()
            change = self.replacement(key)
            new = ssl.PEM_cert_to_DER_cert(change['cert'])
            self.assertNotEqual(old, new)
            with self.assertRaises(Invalid):
                await self.web.action('replace', dict(change, key=self.cfg['key']))
            with self.assertRaises(Invalid):
                await self.web.action('replace', dict(change, mode='monitor'))
            self.assertEqual(old, await self.presented())
            self.web.db.execute('PRAGMA query_only=ON')
            try:
                with self.assertRaisesRegex(Invalid, 'storage'):
                    await self.web.action('replace', change)
            finally:
                self.web.db.execute('PRAGMA query_only=OFF')
            self.assertEqual(old, await self.presented())
            saved = await self.web.action('replace', change)
            self.assertNotIn('-----BEGIN', json.dumps(saved))
            self.assertIs(listener, self.web.routes[key].server)
            self.assertEqual(saved['routes'][0]['blocked'], 1)
            self.assertEqual(new, await self.presented())
            self.assertIn(b'200 OK', await self.request())
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            self.assertEqual(new, await self.presented())
            self.assertIn(b'403 Refused', await self.request('POST'))

    async def test_replace_on_failed_restore_requires_explicit_retry(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            with self.web.db:
                self.web.db.execute('UPDATE routes SET config=? WHERE id=?',
                                    (json.dumps(dict(self.cfg, cert='invalid')), key))
            await self.web.restore()
            self.assertIn(key, self.web.failed)
            change = self.replacement(key)
            saved = await self.web.action('replace', change)
            self.assertFalse(saved['routes'])
            self.assertIn(key, saved['failed'])
            await self.web.action('retry', dict(id=key))
            self.assertEqual(ssl.PEM_cert_to_DER_cert(change['cert']), await self.presented())

    async def test_live_rules_monitor_enforce_restore_and_remove(self):
        with self.isolated():
            cfg = dict(self.cfg, mode='monitor', profile='forms')
            review = await self.web.action('test', cfg)
            active = await self.web.action('apply', dict(id=review['ticket']))
            key = active['routes'][0]['id']
            patch_rule = dict(id=key, path='/headers', method='GET', kind='request', field='')
            contract = dict(id=key, path='/headers', method='POST', kind='json', field='order_id')
            with self.assertRaises(Invalid):
                await self.web.action('add-rule', dict(patch_rule, path='/headers?x=1'))
            await self.web.action('add-rule', patch_rule)
            saved = await self.web.action('add-rule', contract)
            with self.assertRaises(Invalid):
                await self.web.action('add-rule', contract)
            self.assertEqual(len(saved['routes'][0]['rules']), 2)
            self.assertIn(b'200 OK', await self.request())
            self.assertIn(b'200 OK', await self.request('POST', body=b'{}'))
            stats = self.web.snapshot()['routes'][0]
            self.assertEqual((stats['reasons']['rule'], stats['blocked']), (2, 0))
            await self.web.action('block', dict(id=key))
            remove = dict(id=key, rule=stats['rules'][0]['id'])
            with self.assertRaises(Invalid):
                await self.web.action('remove-rule', remove)
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            before = self.calls
            self.assertIn(b'403 Refused', await self.request(path='/headers?view=short'))
            media = 'Content-Type: application/json\r\n'
            for body in (b'{}', b'{', b'{"order_id":1}', b'{"order_id":"a","order_id":"b"}'):
                self.assertIn(b'403 Refused', await self.request('POST', body=body, headers=media))
            good = b'{"order_id":"a"}'
            self.assertIn(b'403 Refused', await self.request('POST', body=good,
                          headers=media+'Content-Encoding: gzip\r\n'))
            self.assertEqual(before, self.calls)
            stats = self.web.snapshot()['routes'][0]
            self.assertEqual((stats['blocked'], stats['reasons']['uninspected']), (6, 1))
            self.assertIn(b'200 OK', await self.request('POST', body=good, headers=media))
            await self.web.action('monitor', dict(id=key))
            await self.web.action('remove-rule', remove)
            await self.web.action('block', dict(id=key))
            self.assertIn(b'200 OK', await self.request())

    async def test_basic_indicators_monitor_block_and_restore(self):
        with self.isolated():
            with self.assertRaisesRegex(Invalid, 'Unknown request indicator pack'):
                await self.web.action('test', dict(self.cfg, screen='unknown'))
            review = await self.web.action('test', dict(self.cfg, mode='monitor', profile='forms',
                                                        screen='basic-v1'))
            route = (await self.web.action('apply', dict(id=review['ticket'])))['routes'][0]
            key = dict(id=route['id'])
            self.assertEqual(route['screening']['requests'], 0)
            self.assertTrue(self.web.requires_screen())
            with self.assertRaisesRegex(Invalid, 'software change is staged'):
                await self.web.action('screen', dict(key, enabled=False), staged=lambda: True)
            self.assertEqual((await self.web.action('status', {}, staged=lambda: True))['routes'][0]['screen'], 'basic-v1')
            sample = '/search?q=UNION+SELECT'
            self.assertIn(b'200 OK', await self.request(path=sample))
            media = 'Content-Type: application/json\r\n'
            body = b'{"fixture":"<script>"}'
            self.assertIn(b'200 OK', await self.request('POST', body=body, headers=media))
            self.assertIn(b'200 OK', await self.request('POST', body=b'opaque'))
            before = self.calls
            await self.web.action('block', key)
            with self.assertRaisesRegex(Invalid, 'Switch to monitoring'):
                await self.web.action('screen', dict(key, enabled=False))
            self.assertIn(b'403 Refused', await self.request(path=sample))
            self.assertIn(b'403 Refused', await self.request('POST', body=body, headers=media))
            self.assertIn(b'403 Refused', await self.request(path='/../fixture?q=UNION+SELECT'))
            self.assertEqual(self.calls, before)
            self.assertIn(b'200 OK', await self.request('POST', body=b'opaque'))
            self.assertIn(b'200 OK', await self.request(path='/normal'))
            row = self.web.snapshot()['routes'][0]
            self.assertEqual((row['matches'], row['blocked'], row['delivered']), (5, 3, 5))
            counts = row['screening']
            self.assertEqual((counts['requests'], counts['matches'], counts['unavailable_bodies']), (8, 5, 2))
            self.assertEqual(counts['indicators'], dict(path_traversal=1, script_markup=2, sql_union=3))
            self.assertNotIn('UNION SELECT', json.dumps(row))
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            row = self.web.snapshot()['routes'][0]
            self.assertEqual(row['screen'], 'basic-v1')
            self.assertEqual(row['screening']['requests'], 0)
            self.assertIn(b'403 Refused', await self.request(path=sample))
            await self.web.action('monitor', key)
            await self.web.action('screen', dict(key, enabled=False))
            self.assertIsNone(self.web.snapshot()['routes'][0]['screen'])
            self.assertFalse(self.web.requires_screen())
            await self.web.action('block', key)
            self.assertIn(b'200 OK', await self.request(path=sample))

    async def test_encrypted_offline_listener_recovery(self):
        with self.isolated():
            result = await self.web.action('test', dict(self.cfg, mode='monitor', screen='basic-v1'))
            active = await self.web.action('apply', dict(id=result['ticket']))
            identity = active['routes'][0]['id']
            await self.web.action('add-rule', dict(id=identity, method='GET',
                                  path='/headers', kind='request', field=''))
            await self.web.action('block', dict(id=identity))
            change = self.replacement(identity)
            await self.web.action('replace', change)
            key, archive = self.root / 'backup.key', self.root / 'routes.enc'
            target = self.root / 'recovered'
            cli = [sys.executable, '-m', 'pr0tect.web_backup']
            subprocess.run([*cli, 'keygen', key], check=True, capture_output=True)
            self.assertEqual(key.stat().st_mode & 0o077, 0)
            self.assertEqual(web_backup.save(self.root / 'state', key, archive), 1)
            sealed = archive.read_bytes()
            self.assertFalse(any(value in sealed for value in
                                 (b'PRIVATE KEY', self.cfg['host'].encode(), identity.encode())))
            with self.assertRaises(FileExistsError):
                web_backup.save(self.root / 'state', key, archive)
            damaged = self.root / 'damaged'
            damaged.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
            with self.assertRaises(InvalidTag):
                web_backup.restore(damaged, key, target)
            other = self.root / 'other.key'
            subprocess.run([*cli, 'keygen', other], check=True, capture_output=True)
            with self.assertRaises(InvalidTag):
                web_backup.restore(archive, other, target)
            self.assertFalse(target.exists())
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                web_backup.restore(archive, key, target)
            key.chmod(0o600)
            with self.assertRaises(FileExistsError):
                web_backup.restore(archive, key, self.root / 'state')
            self.assertEqual(web_backup.restore(archive, key, target), 1)
            self.assertEqual(target.stat().st_mode & 0o077, 0)
            self.assertEqual((target / 'routes.sqlite').stat().st_mode & 0o077, 0)
            self.assertTrue(self.web.routes[identity].server.is_serving())
            await self.web.close()
            self.web = WebServices(target, '127.0.0.1')
            self.assertFalse(self.web.routes)
            await self.web.restore()
            self.assertEqual(self.web.routes[identity].status()['blocked'], 0)
            self.assertEqual(self.web.routes[identity].status()['screen'], 'basic-v1')
            self.assertIn(b'403 Refused', await self.request(path='/../fixture'))
            self.assertIn(b'403 Refused', await self.request())
            self.assertIn(b'200 OK', await self.request(path='/'))

    async def test_empty_backup_cli_does_not_create_routes(self):
        key, archive = self.root / 'routes.key', self.root / 'empty.enc'
        target = self.root / 'inactive'
        cli = [sys.executable, '-m', 'pr0tect.web_backup']
        for args in [('keygen', key), ('save', key, archive, self.root / 'state'),
                     ('restore', key, archive, target)]:
            subprocess.run([*cli, *args], check=True, capture_output=True)
        restored = WebServices(target, '127.0.0.1')
        self.addAsyncCleanup(restored.close)
        await restored.restore()
        self.assertEqual(restored.snapshot()['routes'], [])

    async def plain_origin(self):
        async def count(reader, writer):
            self.calls += 1
            await echo(reader, writer)

        server = await asyncio.start_server(count, '127.0.0.2', 0)
        async def closed():
            await asyncio.wait_for(server.wait_closed(), 5)

        self.addAsyncCleanup(closed)
        self.addCleanup(server.close)
        return dict(self.cfg, protocol='http', port=str(server.sockets[0].getsockname()[1]),
                    listen=free_port(), cert='', key='', ca='')

    async def plain_request(self, cfg, method='GET'):
        reader, writer = await asyncio.open_connection('127.0.0.1', int(cfg['listen']))
        try:
            writer.write(f"{method} /headers HTTP/1.1\r\nHost: {cfg['host']}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_explicit_http_with_policy_and_restart(self):
        with self.isolated():
            cfg = await self.plain_origin()
            for change in (dict(protocol='auto'), dict(key=self.cfg['key']), dict(ca=self.cfg['ca'])):
                with self.assertRaises(Invalid):
                    await self.web.action('test', dict(cfg, **change))
            with self.assertRaises(Invalid):
                await self.web.action('test', dict(self.cfg, port=cfg['port']))
            review = await self.web.action('test', cfg)
            self.assertEqual(review['review']['protocol'], 'http')
            state = await self.web.action('apply', dict(id=review['ticket']))
            row = state['routes'][0]
            self.assertIsNone(row['expires'])
            self.assertEqual(row['delivered'], 0)
            self.assertIn(b'200 OK', await self.plain_request(cfg))
            before = self.calls
            self.assertIn(b'403 Refused', await self.plain_request(cfg, 'POST'))
            self.assertEqual(self.calls, before)
            with self.assertRaises(Invalid):
                await self.web.action('replace', self.replacement(row['id']))
            key = dict(id=row['id'])
            state = await self.web.action('pause', key)
            self.assertEqual(state['paused'][row['id']]['protocol'], 'http')
            self.assertIsNone(state['paused'][row['id']]['origin_trust'])
            with self.assertRaisesRegex(Invalid, 'HTTP services do not use'):
                await self.web.action('destination', dict(key, address=cfg['address'],
                                      port=cfg['port'], trust='system', ca=''))
            with self.assertRaises(OSError):
                await self.plain_request(cfg)
            state = await self.web.action('resume', key)
            self.assertFalse(state['paused'])
            self.assertIn(b'403 Refused', await self.plain_request(cfg, 'POST'))
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            restored = self.web.snapshot()['routes'][0]
            self.assertEqual((restored['protocol'], restored['mode']), ('http', 'block'))
            self.assertIn(b'403 Refused', await self.plain_request(cfg, 'POST'))
            await self.web.action('monitor', dict(id=row['id']))
            self.assertIn(b'200 OK', await self.plain_request(cfg, 'POST'))

    async def test_issuer_delivery_rotates_live_and_on_restart(self):
        with self.isolated():
            result = await self.web.action('test', self.cfg)
            state = await self.web.action('apply', dict(id=result['ticket']))
            identity = state['routes'][0]['id']
            directory = self.root / 'state'
            chain, key = self.root / 'chain.pem', self.root / 'renew.key'

            def issue(offset):
                host = self.cfg['host']
                pem = _issue(datetime.now(timezone.utc) + timedelta(seconds=offset), host,
                             issuer=self.issuer, hostname=host)
                key.write_bytes(pem[pem.index(b'-----BEGIN PRIVATE KEY'):])
                key.chmod(0o600)
                chain.write_bytes(_read(pem)[0].public_bytes(PEM))
                return ssl.PEM_cert_to_DER_cert(chain.read_text())

            initial = await self.presented()
            issue(-10)
            with self.assertRaises(ValueError):
                web_renew.stage(directory, identity, chain, key)
            self.assertEqual(initial, await self.presented())
            renewed = issue(15)
            clean_chain = chain.read_bytes()
            chain.write_bytes(clean_chain + key.read_bytes())
            with self.assertRaises(Invalid) as error:
                web_renew.stage(directory, identity, chain, key)
            self.assertEqual(error.exception.field, 'cert')
            self.assertFalse(self.web.db.execute('SELECT 1 FROM renewals').fetchone())
            self.assertEqual(initial, await self.presented())
            chain.write_bytes(clean_chain)
            subprocess.run([sys.executable, '-m', 'pr0tect.web_renew', directory, identity, chain, key],
                           capture_output=True, check=True)
            self.assertEqual(initial, await self.presented())
            listener = self.web.routes[identity].server
            self.web.watcher = asyncio.create_task(self.web.watch_renewals(0.01))
            async with asyncio.timeout(5):
                while identity not in self.web.renewal_status:
                    await asyncio.sleep(0.01)
            self.assertIs(listener, self.web.routes[identity].server)
            self.assertEqual(renewed, await self.presented())
            self.assertNotIn('-----BEGIN', json.dumps(self.web.snapshot()))
            self.assertIn(b'403 Refused', await self.request('POST'))
            await self.web.close()
            latest = issue(35)
            web_renew.stage(directory, identity, chain, key)
            self.web = WebServices(directory, '127.0.0.1')
            await self.web.restore()
            self.assertEqual(latest, await self.presented())
            self.assertFalse(self.web.db.execute('SELECT 1 FROM renewals').fetchone())

    async def test_invalid_renewal_preserves_current_listener(self):
        with self.isolated():
            review = await self.web.action('test', self.cfg)
            state = await self.web.action('apply', dict(id=review['ticket']))
            identity = state['routes'][0]['id']
            original = await self.presented()
            with self.web.db:
                self.web.db.execute('INSERT INTO renewals VALUES (?,?,?)',
                                    (identity, self.cfg['cert'], 'not a key'))
            await self.web.process_renewals()
            self.assertIn('rejected', self.web.snapshot()['renewals'][identity])
            self.assertEqual(original, await self.presented())
            self.assertFalse(self.web.db.execute('SELECT 1 FROM renewals').fetchone())

    async def test_source_controls_persist_and_use_socket_peer(self):
        with self.isolated():
            review = await self.web.action('test', dict(self.cfg, mode='monitor'))
            state = await self.web.action('apply', dict(id=review['ticket']))
            identity = state['routes'][0]['id']
            key = dict(id=identity)
            local = '127.0.0.1/32'
            other = '192.0.2.0/24'
            empty = dict(allow=[], reputation=[], countries={}, allow_countries=[])

            async def configure(**changes):
                return await self.web.action('sources', dict(key, sources=dict(empty, **changes)))

            with self.assertRaises(Invalid):
                await configure(allow_countries=['US'])
            with self.assertRaises(Invalid):
                await configure(allow=['not a network'])
            await configure(allow=[local], reputation=[local])
            self.assertIn(b'200 OK', await self.request())
            self.assertEqual(self.web.snapshot()['routes'][0]['reasons']['source_reputation'], 1)
            await self.web.action('block', key)
            with self.assertRaises(Invalid):
                await configure()
            before = self.calls
            self.assertIn(b'403 Refused', await self.request(headers='X-Forwarded-For: 192.0.2.1\r\n'))
            self.assertEqual(before, self.calls)
            await self.web.action('monitor', key)
            await configure(countries={'127.0.0.0/8': 'US', local: 'CA'}, allow_countries=['US'])
            await self.web.action('block', key)
            await self.web.close()
            self.web = WebServices(self.root / 'state', '127.0.0.1')
            await self.web.restore()
            self.assertIn(b'403 Refused', await self.request())
            self.assertEqual(self.web.snapshot()['routes'][0]['reasons']['source_country'], 1)
            await self.web.action('monitor', key)
            await configure(allow=[other], countries={other: 'US'}, allow_countries=['US'])
            await self.web.action('block', key)
            self.assertIn(b'403 Refused', await self.request())
            row = self.web.snapshot()['routes'][0]
            self.assertEqual((row['reasons']['unmapped'], row['reasons']['source_allow'], row['matches']), (1, 1, 2))
            await self.web.action('monitor', key)
            cleared = await configure()
            self.assertIsNone(cleared['routes'][0]['sources'])
            await self.web.action('block', key)
            self.assertIn(b'200 OK', await self.request())

    async def persistent_origin(self):
        """A disposable TLS origin for sequential, length-delimited requests."""
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.root / 'server.pem')
        self.origin_connections = 0
        self.origin_requests = 0

        async def serve(reader, writer):
            self.origin_connections += 1
            try:
                while True:
                    head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 8)
                    size = next((int(line.split(b':', 1)[1]) for line in head.split(b'\r\n')
                                 if line.lower().startswith(b'content-length:')), 0)
                    if not 0 <= size <= 8192:
                        return
                    data = await asyncio.wait_for(reader.readexactly(size), 5)
                    self.origin_requests += 1
                    body = data or b'lab response'
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode()
                                 + b'\r\n\r\n')
                    if not head.startswith(b'HEAD '):
                        writer.write(body)
                    await writer.drain()
                    if b'connection: close' in head.lower():
                        return
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()

        origin = await asyncio.start_server(serve, '127.0.0.2', 0, ssl=server)
        self.addCleanup(origin.close)
        return str(origin.sockets[0].getsockname()[1])

    async def test_keep_alive_rechecks_policy_and_reuses_only_one_client_session(self):
        with self.isolated(), self.subTest(transport='https'):
            port = await self.persistent_origin()
            review = await self.web.action('test', dict(self.cfg, port=port, mode='monitor'))
            state = await self.web.action('apply', dict(id=review['ticket']))
            key = state['routes'][0]['id']
            ctx = ssl.create_default_context(cadata=self.cfg['ca'])
            connections = self.origin_connections
            async with asyncio.timeout(10):
                for client in range(2):
                    reader, writer = await asyncio.open_connection('127.0.0.1', int(self.cfg['listen']),
                        ssl=ctx, server_hostname=self.cfg['host'])
                    try:
                        for method in ('GET', 'GET', 'POST'):
                            if method == 'POST':
                                await self.web.action('block', dict(id=key))
                            writer.write(f"{method} / HTTP/1.1\r\nHost: {self.cfg['host']}\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n".encode())
                            await writer.drain()
                            head = await reader.readuntil(b'\r\n\r\n')
                            if method == 'GET':
                                self.assertIn(b'200 OK', head)
                                self.assertEqual(await reader.readexactly(12), b'lab response')
                            else:
                                self.assertIn(b'403 Refused', head)
                                self.assertEqual(await reader.read(), b'')
                        self.assertEqual(self.origin_connections, connections + client + 1)
                    finally:
                        writer.close()
                        await writer.wait_closed()
            row = self.web.snapshot()['routes'][0]
            self.assertEqual((row['delivered'], row['blocked'], row['errors']), (4, 2, 0))

    async def test_http_session_cap_and_idle_close(self):
        with self.isolated():
            cfg = await self.plain_origin()
            review = await self.web.action('test', cfg)
            await self.web.action('apply', dict(id=review['ticket']))
            async with asyncio.timeout(10):
                for idle in (False, True):
                    with patch('pr0tect.web_services.SESSION_REQUESTS', 2), \
                            patch('pr0tect.web_services.NEXT_REQUEST_TIMEOUT', 0.2):
                        reader, writer = await asyncio.open_connection('127.0.0.1', int(cfg['listen']))
                        try:
                            for index in range(1 if idle else 2):
                                writer.write(f"GET / HTTP/1.1\r\nHost: {cfg['host']}\r\nConnection: keep-alive\r\n\r\n".encode())
                                await writer.drain()
                                head = await reader.readuntil(b'\r\n\r\n')
                                self.assertIn(b'200 OK', head)
                                self.assertEqual(b'connection: close' in head.lower(), index == 1)
                                self.assertEqual(await reader.readexactly(12), b'lab response')
                            self.assertEqual(await reader.read(), b'')
                        finally:
                            writer.close()
                            await writer.wait_closed()
            row = self.web.snapshot()['routes'][0]
            self.assertEqual((row['delivered'], row['errors']), (3, 0))
