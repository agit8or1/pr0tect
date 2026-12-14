"""Loopback operator app. Links identify an observation and never authorize changes."""
import asyncio
from collections import OrderedDict
from datetime import timedelta
import hmac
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

    async def respond(self, reader, writer):
        _, message = await asyncio.wait_for(read_request(reader, writer, ADDRESS, self.port), 4)
        head = message.head
        if values(head.headers, b'host') != [f'{ADDRESS}:{self.port}'.encode()]:
            raise Refused(400)
        if head.method == b'POST' and values(head.headers, b'origin') != [self.url.encode()]:
            raise Refused(403)
        return await self.route(message)

    async def handle(self, reader, writer):
        if len(self.connections) >= 16:
            writer.close()
            return
        task = asyncio.current_task()
        self.connections.add(task)
        try:
            try:
                content_type, data = await self.respond(reader, writer)
                status = 200
            except Refused as error:
                status, content_type, data = error.status, 'text/plain', b'Request refused.'
            except (h11.ProtocolError, asyncio.TimeoutError, ValueError):
                status, content_type, data = 400, 'text/plain', b'Invalid lab request.'
            except Exception:
                status, content_type, data = 503, 'text/plain', b'Local control unavailable.'
            writer.write((f'HTTP/1.1 {status} Response\r\nContent-Length: {len(data)}\r\n'
                          f'Content-Type: {content_type}\r\nCache-Control: no-store\r\n'
                          'X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n'
                          'Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n').encode() + data)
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
            self.server = await asyncio.start_server(self.handle, ADDRESS, port, limit=MAX_HEADERS)
        except OSError:
            raise Invalid('Local control port unavailable.') from None
        self.port = self.server.sockets[0].getsockname()[1]
        self.url = f'http://{ADDRESS}:{self.port}'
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
