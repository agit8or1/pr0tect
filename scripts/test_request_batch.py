"""Bounded upstream HTTP/1.1 request writes with unchanged wire semantics."""
import asyncio
import ssl
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import h11

from pr0tect.transport import Message, Refused, forward, values


class Origin:
    """In-memory peer checks exactly what crosses the writer boundary."""

    def __init__(self):
        self.writes = []
        self.closed = False
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        self.reader.feed_eof()

    def write(self, data):
        self.writes.append([data])

    def writelines(self, chunks):
        self.writes.append(list(chunks))

    async def drain(self):
        pass

    def get_extra_info(self, name):
        return None

    def close(self):
        self.closed = True

    def received(self):
        conn = h11.Connection(h11.SERVER)
        conn.receive_data(b''.join(chunk for batch in self.writes for chunk in batch))
        head = conn.next_event()
        body = bytearray()
        while True:
            event = conn.next_event()
            if isinstance(event, h11.Data):
                body.extend(event.data)
            elif isinstance(event, h11.EndOfMessage):
                return head, bytes(body)
            else:
                raise AssertionError(f'Unexpected fixture event {type(event).__name__}')


def message(payload=b''):
    head = h11.Request(method=b'POST' if payload else b'GET', target=b'/test',
                       headers=[(b'host', b'public.test'),
                                (b'content-length', str(len(payload)).encode()),
                                (b'forwarded', b'for=fictional'),
                                (b'x-forwarded-for', b'192.0.2.42'),
                                (b'x-real-ip', b'192.0.2.43'),
                                (b'connection', b'keep-alive'),
                                (b'cookie', b'fictional=1')])
    return Message(head, payload)


class RequestBatchTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, payload, *, secure=True):
        peer = Origin()
        async def authorize():
            self.assertEqual(peer.writes, [], 'No request may leave before authorization')
        gate = AsyncMock(side_effect=authorize)
        origin = urlsplit('https://origin.test:8443' if secure else 'http://origin.test:8080')
        context = ssl.create_default_context() if secure else None
        options = {} if secure else {'authority': 'public.test'}
        with patch('pr0tect.transport.asyncio.open_connection', return_value=(peer.reader, peer)) as dial:
            result = await forward(message(payload), origin, context, authorize=gate, **options)
        self.assertEqual(result.body, b'ok')
        self.assertEqual(result.head.status_code, 200)
        gate.assert_awaited_once()
        dial.assert_awaited_once()
        self.assertEqual(dial.call_args.args, ('127.0.0.1', origin.port))
        self.assertIs(dial.call_args.kwargs['ssl'], context)
        self.assertEqual(dial.call_args.kwargs['server_hostname'], origin.hostname if secure else None)
        self.assertTrue(peer.closed)
        self.assertEqual(len(peer.writes), 1)
        self.assertTrue(all(peer.writes[0]), 'Do not send empty transport buffers')
        head, body = peer.received()
        self.assertEqual(head.target, b'/test')
        self.assertEqual(body, payload)
        self.assertEqual(values(head.headers, b'host'), [b'origin.test:8443' if secure else b'public.test'])
        self.assertEqual(values(head.headers, b'content-length'), [str(len(payload)).encode()])
        self.assertEqual(values(head.headers, b'cookie'), [b'fictional=1'])
        self.assertEqual(values(head.headers, b'connection'), [b'close'])
        self.assertFalse(any(k in (b'forwarded', b'x-forwarded-for', b'x-real-ip') for k, _ in head.headers))

    async def test_bounded_upload_single_write_batch_and_identical_body(self):
        await self.exchange(bytes(range(256))*1024)

    async def test_empty_body_and_plain_transport_have_no_empty_tail(self):
        await self.exchange(b'')
        await self.exchange(b'', secure=False)

    async def test_revoked_authorization_never_writes_request(self):
        peer = Origin()
        gate = AsyncMock(side_effect=Refused(503))
        with patch('pr0tect.transport.asyncio.open_connection', return_value=(peer.reader, peer)):
            with self.assertRaises(Refused) as error:
                await forward(message(b'fictional'), urlsplit('https://origin.test:8443'),
                              ssl.create_default_context(), authorize=gate)
        self.assertEqual(error.exception.status, 503)
        gate.assert_awaited_once()
        self.assertEqual(peer.writes, [])
        self.assertTrue(peer.closed)
