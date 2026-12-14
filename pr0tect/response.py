"""Loopback operator app. Links identify an observation and never authorize changes."""
import asyncio
from collections import OrderedDict
from datetime import timedelta
import hmac
from ipaddress import IPv4Address
import json
from pathlib import Path
import secrets
import time

import h11

from .profile import Invalid, _unique, _utc
from .store import digest, stamp, utcnow
from .transport import MAX_HEADERS, Refused, read_request, values

ADDRESS = '127.0.0.1'


def issue(inv, service):
    """Call from the private terminal after an administrator MFA login."""
    code = secrets.token_urlsafe(24)
    with inv._write():
        inv.show(service)
        inv._event(service, 'response_access', dict(operator=inv.user, digest=digest(code.encode()),
                   expires=stamp(utcnow()+timedelta(minutes=2))))
    return code


def redeem(inv, service, code):
    if not isinstance(code,str) or len(code) != 32:
        raise Refused(403)
    with inv._write():
        row = inv._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
            AND kind='response_access' ORDER BY id DESC LIMIT 1""", (inv.tenant, service)).fetchone()
        item = json.loads(row[0]) if row else {}
        if (item.get('operator') != inv.user or not item.get('digest') or
                not hmac.compare_digest(item['digest'], digest(code.encode())) or
                _utc(item['expires']) <= utcnow()):
            raise Refused(403)
        inv._event(service, 'response_access', dict(operator=inv.user, used=True))


class LocalHTTP:
    def __init__(self):
        self.connections = set()
        self.address = ADDRESS
        self.clients = self.authorization = self.tls_context = None

    async def respond(self, reader, writer):
        _, message = await asyncio.wait_for(read_request(reader, writer, self.address, self.port), 4)
        head = message.head
        if values(head.headers, b'host') != [f'{self.address}:{self.port}'.encode()]:
            raise Refused(400)
        if self.authorization:
            peer = writer.get_extra_info('peername')[0]
            if peer != self.address and not any(IPv4Address(peer) in network for network in self.clients):
                raise Refused(403)
        if head.method == b'POST' and values(head.headers, b'origin') != [self.url.encode()]:
            raise Refused(403)
        if self.authorization:
            reply = await self.authorization.guard(message, peer)
            if reply is not None:
                return reply
        return await self.route(message)

    async def handle(self, reader, writer):
        if len(self.connections) >= 16:
            writer.close()
            return
        task = asyncio.current_task()
        self.connections.add(task)
        extra = ""
        try:
            try:
                result = await self.respond(reader, writer)
                if len(result) == 4:
                    content_type, data, status, extra = result
                else:
                    content_type, data = result
                    status = 200
            except Refused as error:
                status, content_type, data = error.status, 'text/plain', b'Request refused.'
                if self.authorization:
                    data = {
                        400: b'Invalid management request. Use the exact HTTPS address printed by the installer.',
                        401: b'Session expired. Open the dashboard root and sign in.',
                        403: b'Access denied. Check allowed management clients on the VM and use the original HTTPS address for login.',
                        404: b'Page unavailable. Open the dashboard root.',
                        421: b'Unknown management host. Use the exact HTTPS address printed by the installer.',
                        429: b'Too many login attempts. Try again in one minute.'
                    }.get(status, data)
                    print('Management request refused', status, flush=True)
            except (h11.ProtocolError, asyncio.TimeoutError, ValueError):
                status, content_type, data = 400, 'text/plain', b'Invalid lab request.'
            except Exception:
                status, content_type, data = 503, 'text/plain', b'Local control unavailable.'
            writer.write((f'HTTP/1.1 {status} Response\r\nContent-Length: {len(data)}\r\n'
                          f'{extra}Content-Type: {content_type}\r\nCache-Control: no-store\r\n'
                          'X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n'
                          'Referrer-Policy: same-origin\r\nConnection: close\r\n\r\n').encode() + data)
            await asyncio.wait_for(writer.drain(), 4)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.connections.discard(task)
            writer.close()

    async def start(self, port):
        if not 0 <= port <= 65535:
            raise Invalid('Choose a port between 0 and 65535.')
        try:
            if self.address != ADDRESS and not (self.tls_context and self.authorization and self.clients):
                raise Invalid('Private management requires TLS and authentication.')
            settings = dict(ssl=self.tls_context, ssl_handshake_timeout=5) if self.tls_context else {}
            self.server = await asyncio.start_server(self.handle, self.address, port, limit=MAX_HEADERS, **settings)
        except OSError:
            raise Invalid('Local control port unavailable.') from None
        self.port = self.server.sockets[0].getsockname()[1]
        scheme = 'https' if self.tls_context else 'http'
        self.url = f'{scheme}://{self.address}:{self.port}'
        return self.url

    async def close(self):
        self.server.close()
        tasks = list(self.connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.server.wait_closed()


class ResponseApp(LocalHTTP):
    def __init__(self, traffic, *, demo=None):
        super().__init__()
        self.control = traffic
        self.demo = demo
        self.sessions = OrderedDict()
        self.last_notice = {}

    async def start(self, port):
        url = await super().start(port)
        self.control.notify = self.notice
        return url

    def notice(self, key, matches):
        now = time.monotonic()
        rule = matches[0]
        if now - self.last_notice.get(rule, -61) >= 60:
            self.last_notice[rule] = now
            try:
                print(json.dumps(dict(event='traffic_alert', service=self.control.service, rule=rule,
                                      review=self.url+'/response#'+key)), flush=True)
            except OSError:
                pass

    async def close(self):
        self.control.notify = None
        self.sessions.clear()
        await super().close()

    def page(self):
        html = Path(__file__).with_name('ui').joinpath('response.html').read_text(encoding='utf-8')
        return html.replace('@@NONCE@@', secrets.token_hex(20)).replace('@@DEMO@@', self.demo or '').encode()

    async def route(self, message):
        head = message.head
        if head.method == b'GET' and head.target == b'/response' and not message.body:
            return 'text/html; charset=utf-8', self.page()
        if head.method != b'POST' or head.target not in (
                b'/api/response/login', b'/api/response/state', b'/api/response/preview',
                b'/api/response/confirm', b'/api/response/logout'):
            raise Refused(404)
        if (len(message.body) > 2048 or values(head.headers, b'content-type') != [b'application/json']):
            raise Refused(400)
        try:
            payload = json.loads(message.body.decode(), object_pairs_hook=_unique)
            if not isinstance(payload, dict):
                raise Refused(400)
            data = self.perform(head.target.rsplit(b'/', 1)[1].decode(), head.headers, payload)
        except (Invalid, KeyError, TypeError, RecursionError):
            raise Refused(409) from None
        return 'application/json', json.dumps(data).encode()

    def perform(self, command, headers, payload):
        inv = self.control.inv
        inv.require(admin=True)
        if command == 'login' and not self.demo:
            redeem(inv, self.control.service, payload.get('code'))
            session = secrets.token_urlsafe(32)
            self.sessions[session] = time.monotonic()+300
            if len(self.sessions) > 8:
                self.sessions.popitem(last=False)
            return dict(session=session)
        auth = values(headers, b'x-pr0tect-session')
        if len(auth) != 1:
            raise Refused(403)
        token = auth[0].decode('ascii')
        if self.demo:
            if not hmac.compare_digest(self.demo, token):
                raise Refused(403)
        elif self.sessions.get(token, 0) <= time.monotonic():
            raise Refused(403)
        if command == 'logout':
            self.sessions.pop(token, None)
            return {}
        if command == 'state':
            return self.control.state()
        if command == 'preview':
            return self.control.preview(token, **payload)
        return self.control.confirm(token, **payload)
