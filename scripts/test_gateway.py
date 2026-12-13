"""End-to-end monitor checks against a loopback TLS origin and an independent HTTP client."""
import asyncio
import gzip
import json
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab_support import Account
from pr0tect.lab import HOST, ORIGIN, rehearsal, request
from pr0tect.monitor import ruleset
from pr0tect.profile import Invalid
from pr0tect.transport import MAX_REQUEST


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Password derivation is part of fixture setup, outside the request path.
        asyncio.get_running_loop().slow_callback_duration = 5
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / 'atlas'
        account = Account(self.state)
        connection = account.open()
        self.inventory = connection.__enter__()
        self.addCleanup(connection.__exit__, None, None, None)
        lab = rehearsal(self.state, self.inventory)
        self.gateway = await lab.__aenter__()
        self.addAsyncCleanup(lab.__aexit__, None, None, None)
        self.trust = self.gateway.tls.public_root

    async def call(self, *args, **kwargs):
        return await asyncio.to_thread(request, self.gateway.port, self.trust, *args, **kwargs)

    def decisions(self):
        return [e['metadata'] for e in self.inventory.events('portal')['events'] if e['kind'] == 'request']

    async def raw(self, payload):
        reader, writer = await asyncio.open_connection(
            '127.0.0.1', self.gateway.port, ssl=ssl.create_default_context(cafile=self.trust),
            server_hostname=HOST)
        try:
            writer.write(payload)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_hostname_and_origin_trust(self):
        self.assertEqual(self.gateway.server.sockets[0].getsockname()[0], '127.0.0.1')
        with patch('pr0tect.gateway.forward', side_effect=AssertionError('unexpected forwarding')):
            for host in ('other.example', f'{HOST}:1'):
                reply = await self.call('GET', '/preview', headers={'Host': host})
                self.assertEqual(reply[0], 421)
        self.gateway.trust = ssl.create_default_context()
        loop = asyncio.get_running_loop()
        def expected_disconnect(loop, context):
            # The fixture sees a reset when our client rejects its private CA.
            if not isinstance(context.get('exception'), ConnectionResetError):
                loop.default_exception_handler(context)
        # This isolated test owns its event loop, including delayed handshake callbacks.
        loop.set_exception_handler(expected_disconnect)
        self.assertEqual((await self.call('GET', '/preview'))[0], 502)
        self.assertIn('upstream_identity_mismatch',
                      [e['kind'] for e in self.inventory.events('portal')['events']])
        with self.assertRaises(Invalid):
            await self.gateway.start(self.gateway.origin.port)

    async def test_two_routes_independent_and_redacted(self):
        sensitive = 'PRIVATE-VALUE'
        cases = [
            ('POST', '/publish', b'{}', 'application/json; charset=UTF-8', []),
            ('POST', '/publish', sensitive.encode(), 'text/plain', ['WEB-003']),
            ('POST', '/preview', b'abc', 'text/plain', ['WEB-001', 'WEB-002']),
            ('GET', '/preview', None, 'text/plain', []),
            ('PUT', '/publish', b'a' * 8193, 'application/json', ['WEB-001', 'WEB-002']),
        ]
        for method, path, body, media, matches in cases:
            status, _, echoed = await self.call(method, path + '?token=' + sensitive, body,
                                                {'Content-Type': media, 'Authorization': sensitive,
                                                 'Cookie': sensitive})
            self.assertEqual(status, 200)
            self.assertEqual(echoed, body or b'lab response')
            event = self.decisions()[0]
            self.assertEqual(event['matches'], matches)
            self.assertEqual(event['route'], path)
            self.assertEqual(event['ruleset'], 'web-lab-2')
        await self.call('GET', '/' + sensitive)
        self.assertEqual(self.decisions()[0]['gaps'], ['unconfigured_route'])
        self.assertNotIn(sensitive, json.dumps(self.inventory.events('portal')))

    async def test_compare_direct_workflows(self):
        cases = [('GET', '/redirect', None), ('GET', '/cookies', None), ('GET', '/delayed', None),
                 ('POST', '/publish', bytes(range(256)) * 1024), ('HEAD', '/preview', None)]
        for method, target, body in cases:
            direct = await asyncio.to_thread(request, self.gateway.origin.port, self.trust,
                                             method, target, body, host=ORIGIN)
            proxied = await self.call(method, target, body)
            def comparable(response):
                status, headers, content = response
                return status, sorted((k.lower(), v) for k, v in headers), content
            self.assertEqual(comparable(proxied), comparable(direct))
            if body:
                self.assertEqual(self.decisions()[0]['gaps'], ['inspection_budget'])

    async def test_http_framing_and_unsupported_upgrades(self):
        first = b'POST /publish HTTP/1.1\r\nHost: ' + HOST.encode() + b'\r\n'
        for fields in (b'Content-Length: 0\r\nContent-Length: 0',
                       b'Connection: upgrade\r\nUpgrade: other',
                       b'Content-Length: 0\r\nTransfer-Encoding: chunked',
                       b'Host: other.example'):
            reply = await self.raw(first + fields + b'\r\n\r\n')
            self.assertTrue(reply.startswith(b'HTTP/1.1 400 '), reply[:80])
        ok = await self.raw(first + b'Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n')
        self.assertTrue(ok.startswith(b'HTTP/1.1 200 '))
        self.assertTrue(ok.endswith(b'abc'))
        large = await self.raw(first + f'Content-Length: {MAX_REQUEST+1}\r\n\r\n'.encode())
        self.assertTrue(large.startswith(b'HTTP/1.1 413 '))
        self.assertEqual(self.decisions()[0]['inspection'], 'skipped')

    async def test_forwarding_sanitizes_source_and_keeps_payload(self):
        _, _, headers = await self.call('GET', '/headers', headers={
            'X-Forwarded-For': '192.0.2.1', 'Forwarded': 'for=192.0.2.2', 'X-Real-IP': '192.0.2.3',
            'X-Forwarded-Host': 'other.example', 'X-Lab': 'allowed'})
        self.assertNotIn(b'192.0.2.', headers)
        self.assertNotIn(b'other.example', headers)
        self.assertIn(b'allowed', headers)
        self.assertIn(ORIGIN.encode(), headers)
        _, _, data = await self.call('POST', '/publish', b'opaque', {'Content-Encoding': 'gzip'})
        self.assertEqual(data, b'opaque')
        self.assertEqual(self.decisions()[0]['gaps'], ['encoded_body'])

    async def test_gzip_budget_preserves_wire_bytes_and_marks_partial_input(self):
        headers = {'Content-Encoding': 'gzip', 'Content-Type': 'application/json'}
        full = gzip.compress(b'x' * 65536)
        for body, gaps, matches in (
                (gzip.compress(b'x' * 8192), [], []),
                (gzip.compress(b'x' * 8193), [], ['WEB-002']),
                (full, [], ['WEB-002']),
                (gzip.compress(b'x' * 65537), ['expansion_limit'], ['WEB-002']),
                (full[:-2], ['encoded_body'], []),
                (full + full, ['encoded_body'], [])):
            status, _, echoed = await self.call('POST', '/publish', body, headers)
            self.assertEqual((status, echoed), (200, body))
            event = self.decisions()[0]
            self.assertEqual(event['gaps'], gaps)
            self.assertEqual(event['matches'], matches)
            self.assertEqual(event['inspection'], 'skipped' if gaps else 'metadata_only')
        for value in ('br', 'gzip, gzip'):
            await self.call('POST', '/publish', full, dict(headers, **{'Content-Encoding': value}))
            self.assertEqual(self.decisions()[0]['gaps'], ['encoded_body'])
        with patch('pr0tect.monitor.zlib.decompressobj', side_effect=AssertionError('over budget')):
            await self.call('POST', '/publish', b'x' * 65537, headers)
        self.assertEqual(self.decisions()[0]['gaps'], ['inspection_budget'])

    async def test_source_and_rate_matches_do_not_block(self):
        from pr0tect.monitor import Monitor
        policy = (Path(__file__).resolve().parents[1] / 'examples/source-policy.json').read_bytes()
        record = self.inventory.save_policy(policy, 1, 'Observe local traffic')
        self.gateway.monitor = Monitor(record)
        for _ in range(3):
            reply = await self.call('POST', '/publish', b'{}', {
                'Content-Type': 'application/json', 'X-Forwarded-For': '192.0.2.51'})
            self.assertEqual((reply[0], reply[2]), (200, b'{}'))
        event = self.decisions()[0]
        self.assertEqual(event['source'], 'peer')
        self.assertEqual(event['matches'], ['RATE-002'])
        self.assertEqual(event['gaps'], ['unknown_country'])
        self.assertEqual(event['policy_revision'], 2)

    async def test_limits_ruleset_pin_and_live_rotation(self):
        with patch('pr0tect.monitor.RULE_DIGEST', 'incorrect'), self.assertRaises(Invalid):
            ruleset()
        with patch('pr0tect.gateway.MAX_ACTIVE', 0):
            self.assertEqual((await self.call('GET', '/preview'))[0], 503)
            self.assertEqual(self.decisions()[0]['gaps'], ['concurrency_limit'])
        with patch('pr0tect.gateway.DEADLINE', .03):
            self.assertEqual((await self.call('GET', '/delayed'))[0], 504)
            self.assertEqual(self.decisions()[0]['status'], 504)
        first = self.gateway.tls.status()['sha256']
        self.gateway.tls.refresh(rotate=True)
        self.assertNotEqual(first, self.gateway.tls.status()['sha256'])
        self.assertEqual((await self.call('GET', '/preview'))[0], 200)

    async def h2_call(self, method, path, payload=b'', *, authority=HOST, headers=()):
        from h2.connection import H2Connection
        from h2.events import DataReceived, ResponseReceived, StreamEnded
        context = ssl.create_default_context(cafile=self.trust)
        context.set_alpn_protocols(['h2'])
        reader, writer = await asyncio.open_connection('127.0.0.1', self.gateway.port,
                                                       ssl=context, server_hostname=HOST)
        try:
            self.assertEqual(writer.get_extra_info('ssl_object').selected_alpn_protocol(), 'h2')
            client = H2Connection()
            client.initiate_connection()
            client.send_headers(1, [(b':method', method), (b':scheme', b'https'),
                                    (b':authority', authority.encode()), (b':path', path),
                                    *headers], end_stream=not payload)
            offset, response, body = 0, [], bytearray()
            while True:
                while offset < len(payload) and client.local_flow_control_window(1) > 0:
                    size = min(client.local_flow_control_window(1), client.max_outbound_frame_size,
                               len(payload) - offset)
                    client.send_data(1, payload[offset:offset+size], end_stream=offset+size == len(payload))
                    offset += size
                writer.write(client.data_to_send())
                await writer.drain()
                data = await asyncio.wait_for(reader.read(16384), 3)
                self.assertTrue(data, 'HTTP/2 connection closed before the response')
                for event in client.receive_data(data):
                    if isinstance(event, ResponseReceived):
                        response = event.headers
                    if isinstance(event, DataReceived):
                        body.extend(event.data)
                        client.acknowledge_received_data(event.flow_controlled_length, 1)
                    if isinstance(event, StreamEnded):
                        return int(dict(response)[b':status']), response, bytes(body)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_h2_terminates_tls_and_preserves_cookie_fields_and_upload(self):
        status, headers, body = await self.h2_call(b'GET', b'/cookies')
        self.assertEqual((status, body), (200, b'lab response'))
        self.assertEqual([v for k, v in headers if k == b'set-cookie'], [b'a=1; HttpOnly', b'b=2; Secure'])
        self.assertNotIn(b'connection', dict(headers))
        payload = bytes(range(256)) * 1024
        status, _, body = await self.h2_call(b'POST', b'/publish', payload,
                                            headers=[(b'content-type', b'application/json')])
        self.assertEqual((status, len(body)), (200, len(payload)))
        self.assertTrue(body == payload)
        decision = self.decisions()[0]
        self.assertEqual(decision['protocol'], 'h2')
        self.assertEqual(decision['matches'], ['WEB-002'])
        self.assertEqual(decision['gaps'], ['inspection_budget'])
        self.gateway.tls.refresh(rotate=True)
        self.assertEqual((await self.h2_call(b'HEAD', b'/preview'))[2], b'')
        self.assertEqual((await self.call('GET', '/preview'))[0], 200)

    async def test_h2_rejects_unsupported_or_conflicting_requests(self):
        with patch('pr0tect.gateway.forward', side_effect=AssertionError('Unexpected forwarding')):
            self.assertEqual((await self.h2_call(b'GET', b'/preview', authority='wrong.example'))[0], 421)
            self.assertEqual((await self.h2_call(b'TRACE', b'/preview'))[0], 400)
            self.assertEqual((await self.h2_call(b'GET', b'/preview', headers=[
                (b'content-length', b'0'), (b'content-length', b'0')]))[0], 400)
        self.assertEqual(self.decisions()[0]['inspection'], 'skipped')
