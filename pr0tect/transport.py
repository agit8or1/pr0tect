"""Bounded, sequential HTTP/1.1 exchanges for the loopback lab."""
import asyncio
import ssl
import time
from dataclasses import dataclass

import h11

MAX_HEADERS = 16 * 1024
MAX_REQUEST = 1024 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
HOP = {b'connection', b'keep-alive', b'transfer-encoding', b'upgrade', b'te', b'trailer',
       b'proxy-authenticate', b'proxy-authorization', b'proxy-connection'}


class IdleClose(Exception):
    """The client disconnected between requests on a reusable connection."""


class Refused(Exception):
    def __init__(self, status):
        self.status = status


@dataclass
class Message:
    head: h11.Request | h11.Response
    body: bytes


def values(headers, field):
    return [v for k, v in headers if k == field]


def _tokens(headers, name):
    return {token.strip().lower() for value in values(headers, name) for token in value.split(b',')}


async def _head(reader, conn, error, *, idle=False):
    try:
        raw = await reader.readuntil(b'\r\n\r\n')
    except asyncio.IncompleteReadError as exc:
        if idle and not exc.partial:
            raise IdleClose from None
        raise Refused(error) from None
    except asyncio.LimitOverrunError:
        raise Refused(error) from None
    lines = raw[:-4].split(b'\r\n')
    if len(raw) > MAX_HEADERS or len(lines) > 101 or any(
            b'\n' in line or b'\r' in line or line.startswith((b' ', b'\t')) for line in lines):
        raise Refused(error)
    # Reject ambiguity before h11 coalesces equivalent lengths.
    pairs = [line.partition(b':') for line in lines[1:]]
    lengths = [v.strip() for k, _, v in pairs if k.lower() == b'content-length']
    transfers = [v.strip().lower() for k, _, v in pairs if k.lower() == b'transfer-encoding']
    if (len(lengths) > 1 or (lengths and (transfers or not lengths[0].isdigit()))
            or (transfers and transfers != [b'chunked'])):
        raise Refused(error)
    conn.receive_data(raw)
    return conn.next_event()


async def _body(reader, conn, budget, error):
    data = bytearray()
    while True:
        event = conn.next_event()
        if event is h11.NEED_DATA:
            conn.receive_data(await reader.read(65536))
        elif isinstance(event, h11.Data):
            if len(data) + len(event.data) > budget:
                raise Refused(413 if error == 400 else error)
            data.extend(event.data)
        elif isinstance(event, h11.EndOfMessage) and not event.headers:
            return bytes(data)
        else:
            raise Refused(error)


def validate_request(head, host, port):
    headers = head.headers
    authority = values(headers, b'host')
    if len(authority) != 1 or authority[0].lower() not in (host.encode(), f'{host}:{port}'.encode()):
        raise Refused(421)
    if (not head.target.startswith(b'/') or head.target.startswith(b'//') or b'#' in head.target
            or b'\\' in head.target or head.method in (b'CONNECT', b'TRACE')
            or values(headers, b'upgrade') or values(headers, b'trailer')
            or _tokens(headers, b'connection') - {b'close', b'keep-alive'}):
        raise Refused(400)
    if any(int(v) > MAX_REQUEST for v in values(headers, b'content-length')):
        raise Refused(413)


async def read_request(reader, writer, host, port, *, idle=False):
    conn = h11.Connection(h11.SERVER, MAX_HEADERS)
    head = await _head(reader, conn, 400, idle=idle)
    if not isinstance(head, h11.Request) or head.http_version != b'1.1':
        raise Refused(400)
    validate_request(head, host, port)
    headers = head.headers
    expect = values(headers, b'expect')
    if expect:
        if [v.lower() for v in expect] != [b'100-continue']:
            raise Refused(417)
        writer.write(conn.send(h11.InformationalResponse(status_code=100, headers=[])))
        await writer.drain()
    return conn, Message(head, await _body(reader, conn, MAX_REQUEST, 400))


def _outgoing(headers):
    excluded = HOP | _tokens(headers, b'connection')
    return [(k, v) for k, v in headers if k not in excluded]


class OriginSession:
    """One verified upstream per client. Never retry a request or lend a socket to another client."""
    def __init__(self):
        self.link = None
        self.valid_until = 0

    def close(self):
        if self.link:
            self.link[1].close()
            self.link = None

    def acquire(self, origin, tls):
        if self.link:
            reader, writer, conn, destination, context = self.link
            if (origin == destination and tls is context and time.time() < self.valid_until and not reader.at_eof()
                    and not reader.exception() and not writer.is_closing()):
                self.link = None
                return reader, writer, conn
            self.close()


async def forward(message, origin, tls, *, verified=None, session=None, authorize=None, connected=None,
                  address=None, public_host=None, client_ip=None, authority=None, identity_only=False):
    """Use loopback for lab traffic or an explicitly pinned live address. Never follow redirects."""
    plain = origin.scheme == 'http'
    if plain:
        if tls is not None or session or verified or not authority or public_host or client_ip:
            raise Refused(502)
    elif origin.scheme != 'https' or not tls:
        raise Refused(502)
    reused = session.acquire(origin, tls) if session else None
    if reused:
        reader, writer, conn = reused
    else:
        reader, writer = await asyncio.open_connection(
            address or '127.0.0.1', origin.port or (80 if plain else 443), ssl=tls, server_hostname=None if plain else origin.hostname, limit=MAX_HEADERS)
        conn = h11.Connection(h11.CLIENT, MAX_HEADERS)
    kept = False
    try:
        if connected:
            connected(writer.get_extra_info('sockname'))
        connection = writer.get_extra_info('ssl_object')
        if session and not reused:
            session.valid_until = ssl.cert_time_to_seconds(connection.getpeercert()['notAfter'])
        if verified:
            verified(connection.getpeercert(binary_form=True))
        head = message.head
        headers = [(k, v) for k, v in _outgoing(head.headers) if k not in
                   (b'host', b'expect', b'forwarded', b'content-length', b'x-real-ip')
                   and not k.startswith(b'x-forwarded-')]
        if identity_only:
            headers = [(k,v) for k,v in headers if k!=b'accept-encoding']
            headers.append((b'accept-encoding',b'identity'))
        headers.append((b'host', (public_host or authority or origin.netloc).encode()))
        if client_ip:
            headers.extend([(b'x-forwarded-for',client_ip.encode()),(b'x-forwarded-proto',b'https')])
        if not session:
            headers.append((b'connection', b'close'))
        if message.body or values(head.headers, b'content-length') or values(head.headers, b'transfer-encoding'):
            headers.append((b'content-length', str(len(message.body)).encode()))
        # Revalidate after any await for a new origin connection, immediately
        # before the first write, even for a previously admitted client.
        if authorize:
            await authorize()
        writer.write(conn.send(h11.Request(method=head.method, target=head.target, headers=headers)))
        if message.body:
            writer.write(conn.send(h11.Data(data=message.body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()
        for _ in range(5):
            response = await _head(reader, conn, 502)
            if isinstance(response, h11.Response):
                body = await _body(reader, conn, MAX_RESPONSE, 502)
                # Only reuse completely framed, length-delimited responses.
                if (session and response.http_version == b'1.1' and
                        len(values(response.headers, b'content-length')) == 1 and
                        not values(response.headers, b'transfer-encoding') and
                        conn.our_state is h11.DONE and conn.their_state is h11.DONE and
                        not conn.trailing_data[0] and not reader.at_eof()):
                    conn.start_next_cycle()
                    session.link = reader, writer, conn, origin, tls
                    kept = True
                return Message(response, body)
            if not isinstance(response, h11.InformationalResponse) or response.status_code == 101:
                break
        raise Refused(502)
    finally:
        if not kept:
            writer.close()


def send_response(writer, conn, message, *, reuse=False):
    headers = _outgoing(message.head.headers)
    if not reuse:
        headers.append((b'connection', b'close'))
    response = h11.Response(status_code=message.head.status_code, reason=message.head.reason,
                            headers=headers)
    # Serialize the complete bounded response before writing its first byte.
    chunks = [conn.send(response)]
    if message.body:
        chunks.append(conn.send(h11.Data(data=message.body)))
    chunks.append(conn.send(h11.EndOfMessage()))
    # EndOfMessage can produce an empty buffer. A zero-length tail must
    # never keep a plain socket's write queue open after the response.
    writer.writelines([chunk for chunk in chunks if chunk])
    return reuse and conn.our_state is h11.DONE and conn.their_state is h11.DONE
