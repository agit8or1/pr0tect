"""Synthetic in-memory HTTP/2 peer with real framing and flow-control state."""
import unittest
from collections import deque

import h11
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded
from h2.settings import SettingCodes

from pr0tect.http2 import Stream
from pr0tect.transport import Message, Refused


HOST = 'batch.example.test'
PAYLOAD = bytes(range(256)) * 1024


class Peer:
    def __init__(self, window, *, reset=False):
        self.client = H2Connection()
        self.client.initiate_connection()
        if window != 65535:
            self.client.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: window})
            self.client.increment_flow_control_window(window - 65535)
        self.client.send_headers(1, [(b':method', b'GET'), (b':scheme', b'https'),
                                    (b':authority', HOST.encode()), (b':path', b'/test')],
                                 end_stream=True)
        self.pending = deque([self.client.data_to_send()])
        self.writes = []
        self.body = bytearray()
        self.headers = []
        self.ended = False
        self.reset = reset
        self.reset_sent = False

    async def read(self, size):
        if not self.pending:
            raise AssertionError('Peer was asked to read without a pending frame')
        return self.pending.popleft()

    def write(self, wire):
        if not wire:
            return
        self.writes.append(len(wire))
        for event in self.client.receive_data(wire):
            if isinstance(event, ResponseReceived):
                self.headers = event.headers
            if isinstance(event, DataReceived):
                self.body.extend(event.data)
                if self.reset:
                    if not self.reset_sent:
                        self.client.reset_stream(event.stream_id)
                        self.reset_sent = True
                else:
                    self.client.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            if isinstance(event, StreamEnded):
                self.ended = True
        data = self.client.data_to_send()
        if data:
            self.pending.append(data)

    async def drain(self):
        pass


class ResponseBatch(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, peer):
        stream = Stream(peer, peer, reusable=True)
        request = await stream.read(HOST, 443)
        self.assertEqual(request.head.target, b'/test')
        peer.writes.clear()
        message = Message(h11.Response(status_code=200, headers=[
            (b'content-length', str(len(PAYLOAD)).encode()),
            (b'set-cookie', b'a=1'), (b'set-cookie', b'b=2')]), PAYLOAD)
        return stream, message

    async def test_high_window_batches_frames_without_changing_response(self):
        peer = Peer(262144)
        stream, message = await self.exchange(peer)
        self.assertTrue(await stream.respond(message, reuse=True))
        self.assertEqual(peer.body, PAYLOAD)
        self.assertTrue(peer.ended)
        self.assertEqual([v for k, v in peer.headers if k == b'set-cookie'], [b'a=1', b'b=2'])
        self.assertIsNone(stream.stream)
        # At most four 64 KiB data batches and a possible control-only write.
        self.assertLessEqual(len(peer.writes), 5)
        self.assertLessEqual(max(peer.writes), 65536 + 1024)

    async def test_default_window_receives_updates_and_preserves_body(self):
        peer = Peer(65535)
        stream, message = await self.exchange(peer)
        self.assertTrue(await stream.respond(message, reuse=True))
        self.assertEqual(peer.body, PAYLOAD)
        self.assertTrue(peer.ended)
        self.assertGreater(len(peer.writes), 1)

    async def test_reset_while_waiting_for_window_stops_response(self):
        peer = Peer(65535, reset=True)
        stream, message = await self.exchange(peer)
        with self.assertRaises(Refused):
            await stream.respond(message, reuse=True)
        self.assertTrue(peer.reset_sent)
        self.assertLessEqual(len(peer.body), 65535)
        self.assertFalse(peer.ended)
