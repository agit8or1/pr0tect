"""One active HTTP/2 stream per TLS connection, forwarded over verified HTTP/1.1."""
import h11
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (ConnectionTerminated, DataReceived, RequestReceived, StreamEnded,
                       StreamReset, TrailersReceived)
from h2.exceptions import H2Error
from h2.settings import SettingCodes

from .transport import HOP, MAX_HEADERS, MAX_REQUEST, IdleClose, Message, Refused, _outgoing, validate_request, values


RESPONSE_BATCH = 65536


def translate(headers, host, port):
    pseudo = {k: v for k, v in headers if k.startswith(b':')}
    fields = [(k, v) for k, v in headers if not k.startswith(b':')]
    if (set(pseudo) != {b':method', b':scheme', b':authority', b':path'}
            or pseudo[b':scheme'] != b'https' or len(fields) > 99
            or any(k in HOP for k, _ in fields) or values(fields, b'expect')):
        raise Refused(400)
    authority = pseudo[b':authority']
    claims = values(fields, b'host')
    if claims and claims != [authority]:
        raise Refused(400)
    lengths = values(fields, b'content-length')
    if len(lengths) > 1 or any(not n.isdigit() or len(n) > 15 for n in lengths):
        raise Refused(400)
    if not claims:
        fields.append((b'host', authority))
    head = h11.Request(method=pseudo[b':method'], target=pseudo[b':path'], headers=fields)
    validate_request(head, host, port)
    return head


class Stream:
    def __init__(self, reader, writer, *, reusable=False):
        self.reusable = reusable
        self.reader, self.writer = reader, writer
        self.conn = H2Connection(config=H2Configuration(client_side=False))
        self.conn.decoder.max_header_list_size = MAX_HEADERS
        self.stream = None
        self.started = False
        self.initialized = False

    async def receive(self):
        data = await self.reader.read(65536)
        if not data:
            if self.stream is None and self.initialized:
                raise IdleClose
            raise Refused(400)
        events = self.conn.receive_data(data)
        for event in events:
            if isinstance(event, ConnectionTerminated) and self.stream is None:
                raise IdleClose
            if isinstance(event, (StreamReset, ConnectionTerminated)):
                raise Refused(400)
            if isinstance(event, RequestReceived):
                if self.stream is not None:
                    raise Refused(400)
                self.stream = event.stream_id
        return events

    async def flush(self):
        pending = self.conn.data_to_send()
        if pending:
            self.writer.write(pending)
            await self.writer.drain()

    async def read(self, host, port):
        if not self.initialized:
            self.conn.initiate_connection()
            settings = {SettingCodes.MAX_CONCURRENT_STREAMS: 1,
                        SettingCodes.MAX_HEADER_LIST_SIZE: MAX_HEADERS}
            if self.reusable:
                # One bounded upload per connection. Avoid stalling large transfers
                # every 64 KiB while keeping the request size cap independent.
                settings[SettingCodes.INITIAL_WINDOW_SIZE] = 262144
                self.conn.increment_flow_control_window(262144 - 65535)
            self.conn.update_settings(settings)
            await self.flush()
            self.initialized = True
        head, body = None, bytearray()
        while True:
            for event in await self.receive():
                if isinstance(event, RequestReceived):
                    head = translate(event.headers, host, port)
                elif isinstance(event, DataReceived):
                    if len(body) + len(event.data) > MAX_REQUEST:
                        raise Refused(413)
                    body.extend(event.data)
                    self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, TrailersReceived):
                    raise Refused(400)
                elif isinstance(event, StreamEnded):
                    if head is None:
                        raise Refused(400)
                    return Message(head, bytes(body))
            await self.flush()

    async def respond(self, message, *, reuse=False):
        headers = [(b':status', str(message.head.status_code).encode()), *_outgoing(message.head.headers)]
        body = message.body
        self.conn.send_headers(self.stream, headers, end_stream=not body)
        self.started = True
        offset = batched = 0
        while offset < len(body):
            count = min(self.conn.local_flow_control_window(self.stream),
                        self.conn.max_outbound_frame_size, len(body) - offset,
                        RESPONSE_BATCH - batched)
            if count <= 0:
                await self.flush()
                batched = 0
                await self.receive()
                continue
            self.conn.send_data(self.stream, body[offset:offset+count], end_stream=offset+count == len(body))
            offset += count
            batched += count
            # Coalesce legal HTTP/2 frames into bounded TLS writes. Flush
            # before waiting for flow-control credit and at the response end.
            if batched == RESPONSE_BATCH and offset < len(body):
                await self.flush()
                batched = 0
        if not reuse:
            self.conn.close_connection()
        await self.flush()
        if reuse:
            self.stream = None
            self.started = False
        return reuse

    def error(self, status):
        try:
            if self.stream is not None and not self.started:
                self.conn.send_headers(self.stream, [(b':status', str(status).encode())], end_stream=True)
            self.conn.close_connection(error_code=ErrorCodes.NO_ERROR if self.stream else ErrorCodes.PROTOCOL_ERROR)
        except H2Error:
            pass
        self.writer.write(self.conn.data_to_send())
