"""One loopback HTTPS listener, one explicitly approved TLS origin, monitor by default."""
import asyncio
import json
import sqlite3
import ssl
from contextlib import suppress
from urllib.parse import urlsplit

import h11

from .certificates import LabTLS, lab_name
from .monitor import Monitor
from .http2 import H2Error, Stream
from .profile import Invalid
from .transport import MAX_HEADERS, Refused, forward, read_request, send_response

MAX_ACTIVE = 32
DEADLINE = 10


class Gateway:
    def __init__(self, directory, inventory, service, ca, *, identity=None):
        inventory.require(admin=True)
        self.inventory = inventory
        self.service = service
        record = inventory.show(service)
        profile = record['profile']
        if not record['approved_sha256'] or record['review']['missing']:
            raise Invalid('An approved complete lab profile is required.')
        self.host = lab_name(profile['hostname'])
        self.origin = urlsplit(profile['upstream'])
        if self.origin.scheme != 'https':
            raise Invalid('Only verified HTTPS lab origins are supported.')
        lab_name(self.origin.hostname)
        self.trust = ssl.create_default_context(cafile=ca)
        self.trust.set_alpn_protocols(['http/1.1'])
        self.verified_origin = None
        self.monitor = Monitor(inventory.show(service, policy=True))
        self.revision = record['revision']
        if identity:
            from .identity import ManagedTLS
            self.tls = ManagedTLS(directory, inventory, service, *identity)
        else:
            self.tls = LabTLS(directory, inventory, service)
        self.tls.protocols = ['h2', 'http/1.1']
        self.stage = None
        self.maintenance = None
        self.active = set()
        self.lost_events = 0

    def attach(self, stage):
        if stage.inv is not self.inventory or stage.service != self.service:
            raise Invalid('Pilot service mismatch.')
        stage.tick()
        self.stage = stage
        if getattr(self, 'server', None) and not self.maintenance:
            self.maintenance = asyncio.create_task(self._expire())

    async def _expire(self):
        while True:
            await asyncio.sleep(1)
            try:
                self.stage.tick()
            except (sqlite3.Error, Invalid):
                # Recheck synchronously before every request. No unlogged transition.
                self.lost_events += 1

    async def start(self, port=0):
        if type(port) is not int or not 0 <= port <= 65535:
            raise Invalid('Use a valid lab port.')
        if port and port == (self.origin.port or 443):
            raise Invalid('The origin and listener cannot share a port.')
        self.tls.refresh()
        self.server = await asyncio.start_server(
            self.handle, '127.0.0.1', port, ssl=self.tls.context, ssl_handshake_timeout=5,
            limit=MAX_HEADERS, backlog=64)
        self.port = self.server.sockets[0].getsockname()[1]
        if self.port == (self.origin.port or 443):
            self.server.close()
            await self.server.wait_closed()
            raise Invalid('Origin port collision. Choose a different lab port.')
        self.watcher = asyncio.create_task(self.tls.watch())
        self.inventory._db.execute('PRAGMA busy_timeout=25')
        if self.stage:
            self.maintenance = asyncio.create_task(self._expire())
        return dict(address='127.0.0.1', port=self.port, mode=self.stage.state.get('mode', 'monitor') if self.stage else 'monitor',
                    profile_revision=self.revision, policy_revision=self.monitor.revision,
                    **self.tls.status())

    async def close(self):
        self.server.close()
        if self.maintenance:
            self.maintenance.cancel()
            with suppress(asyncio.CancelledError):
                await self.maintenance
            self.maintenance = None
        self.watcher.cancel()
        with suppress(asyncio.CancelledError):
            await self.watcher
        for task in list(self.active):
            task.cancel()
        await asyncio.gather(*list(self.active), return_exceptions=True)
        await self.server.wait_closed()
        self.inventory._db.execute('PRAGMA busy_timeout=5000')

    def record(self, kind, metadata):
        # Only allowlisted, locally generated fields reach SQLite. Retain the last
        # 1,000 gateway decisions per service, separately from the management history.
        try:
            with self.inventory._write():
                self.inventory._event(self.service, kind, {
                    **metadata, 'profile_revision': self.revision, 'lost_events': self.lost_events})
                if kind == 'request':
                    self.inventory._db.execute("""
                        DELETE FROM events WHERE tenant=? AND service=? AND kind='request'
                        AND id <= (SELECT id FROM events WHERE tenant=? AND service=?
                                   AND kind='request' ORDER BY id DESC LIMIT 1 OFFSET 1000)
                        """, (self.inventory.tenant, self.service) * 2)
            self.lost_events = 0
        except (sqlite3.Error, Invalid):
            self.lost_events += 1

    def remember_origin(self, der):
        # Retain only the latest successfully authenticated public leaf in memory.
        from .store import stamp, utcnow
        self.verified_origin = der, stamp(utcnow())

    async def exchange(self, reader, writer, metadata, stream):
        try:
            if stream:
                request = await stream.read(self.host, self.port)
            else:
                conn, request = await read_request(reader, writer, self.host, self.port)
        except h11.ProtocolError:
            raise Refused(400) from None
        head = request.head
        peer = writer.get_extra_info('peername')
        metadata.update(self.monitor.inspect(head.method, head.target, head.headers,
                                             len(request.body), peer[0] if peer else None,
                                             body=request.body))
        if self.stage is not None:
            try:
                denied = self.stage.decide(metadata, peer[0] if peer else None, self.revision)
            except (sqlite3.Error, Invalid):
                raise Refused(503) from None
            if denied:
                raise Refused(403)
        try:
            response = await forward(request, self.origin, self.trust, verified=self.remember_origin)
            if stream:
                await stream.respond(response)
            else:
                send_response(writer, conn, response)
            return response.head.status_code
        except ssl.SSLCertVerificationError:
            self.verified_origin = None
            self.record('upstream_identity_mismatch', {})
            raise Refused(502) from None
        except (OSError, h11.ProtocolError):
            raise Refused(502) from None

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        tls = writer.get_extra_info('ssl_object')
        stream = Stream(reader, writer) if tls and tls.selected_alpn_protocol() == 'h2' else None
        metadata = dict(mode='monitor', protocol='h2' if stream else 'http/1.1', inspection='skipped', gaps=['transport'],
                        matches=[], policy_revision=self.monitor.revision)
        status = 503
        try:
            if len(self.active) >= MAX_ACTIVE:
                raise Refused(503)
            self.active.add(task)
            try:
                status = await asyncio.wait_for(self.exchange(reader, writer, metadata, stream), DEADLINE)
            except H2Error:
                raise Refused(400) from None
            except asyncio.TimeoutError:
                raise Refused(504) from None
        except Refused as error:
            status = error.status
            if metadata['gaps'] == ['transport']:
                reason = {413: 'request_limit', 421: 'unknown_host', 503: 'concurrency_limit',
                          504: 'request_timeout'}.get(status, 'transport')
                metadata['gaps'] = [reason]
            if stream:
                stream.error(status)
            else:
                writer.write(f'HTTP/1.1 {status} Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
        except OSError:
            status = 499
        finally:
            if task in self.active and not writer.is_closing():
                try:
                    await asyncio.wait_for(writer.drain(), DEADLINE)
                except (OSError, asyncio.TimeoutError):
                    writer.transport.abort()
                    status = 499
            self.active.discard(task)
            self.record('request', dict(metadata, status=status))
            writer.close()


async def serve(directory, inventory, service, ca, port, identity=None):
    gateway = Gateway(directory, inventory, service, ca, identity=identity)
    result = await gateway.start(port)
    print(json.dumps(result), flush=True)
    try:
        await gateway.server.serve_forever()
    finally:
        await gateway.close()
