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
from .traffic import Traffic, selection, source_tag
from .journal import RequestJournal, retain
from .http2 import H2Error, Stream
from .profile import Invalid
from .store import utcnow
from .transport import (MAX_HEADERS, IdleClose, OriginSession, Refused, _tokens, forward,
                        read_request, send_response)

MAX_ACTIVE = 32
MAX_CONNECTIONS = 200
MAX_REQUESTS_PER_CONNECTION = 4096
MAX_SESSION_SECONDS = 1800
DEADLINE = 10


class SessionHandler:
    """One connection, one upstream session, and identical inspection in both modes."""
    def remember_origin(self, der):
        # Retain only the latest successfully authenticated public leaf in memory.
        from .store import stamp, utcnow
        self.verified_origin = der, stamp(utcnow())

    async def inspect_request(self, request, peer):
        head = request.head
        return self.monitor.inspect(head.method, head.target, head.headers,
                                    len(request.body), peer, body=request.body)

    async def inbound(self, request, peer, metadata):
        version = self.generation.value
        tag = None
        if version or metadata['matches']:
            tag = source_tag(self.source_key, self.monitor.sources, peer, request.head.headers)
        if metadata['matches']:
            # Only the parent handles alerts. Remove the temporary tag before audit.
            metadata['_source_tag'] = tag
        async def check(item):
            if hasattr(self, 'traffic'):
                denied = self.traffic.decision(item)
            else:
                denied = await self.request('traffic', item)
            if denied:
                metadata.update(pause_id=denied, mode='paused', denied=True)
                raise Refused(503)

        if version:
            await check(selection(metadata, tag))

        async def authorize():
            # Re-evaluate only active pauses after a control change during TLS
            # setup. Do not count the same detection a second time.
            seen = version
            while self.generation.value != seen:
                seen = self.generation.value
                if seen:
                    current = source_tag(self.source_key, self.monitor.sources, peer, request.head.headers)
                    await check(dict(selection(metadata, current), recheck=True))
        return authorize

    async def exchange(self, reader, writer, metadata, stream, session, reuse, idle):
        try:
            if stream:
                request = await stream.read(self.host, self.port)
            else:
                conn, request = await read_request(reader, writer, self.host, self.port, idle=idle)
                # Never reuse a connection with ambiguous buffered bytes.
                reuse = (reuse and not conn.trailing_data[0] and
                         b'close' not in _tokens(request.head.headers, b'connection'))
        except h11.ProtocolError:
            raise Refused(400) from None
        peer = writer.get_extra_info('peername')
        metadata.update(await self.inspect_request(request, peer[0] if peer else None))
        authorize = await self.inbound(request, peer[0] if peer else None, metadata)
        if self.stage is not None:
            try:
                denied = self.stage.decide(metadata, peer[0] if peer else None, self.revision)
            except (sqlite3.Error, Invalid):
                raise Refused(503) from None
            if denied:
                raise Refused(403)
        try:
            response = await forward(request, self.origin, self.trust, verified=self.remember_origin,
                                     session=session, authorize=authorize)
            if stream:
                again = await stream.respond(response, reuse=reuse)
            else:
                again = send_response(writer, conn, response, reuse=reuse)
            return response.head.status_code, again
        except ssl.SSLCertVerificationError:
            self.verified_origin = None
            self.record('upstream_identity_mismatch', {})
            raise Refused(502) from None
        except (OSError, h11.ProtocolError):
            raise Refused(502) from None

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        tls = writer.get_extra_info('ssl_object')
        stream = None
        if tls and tls.selected_alpn_protocol() == 'h2':
            stream = Stream(reader, writer, reusable=self.session_requests > 1)
        session = OriginSession() if self.session_requests > 1 else None
        loop = asyncio.get_running_loop()
        life = MAX_SESSION_SECONDS
        if session and getattr(self.tls, 'active', None):
            life = min(life, (self.tls.active[0].not_valid_after_utc - utcnow()).total_seconds())
        end = loop.time() + life
        limit = self.connections if self.connections is not None else MAX_ACTIVE
        admitted = len(self.active) < limit
        if admitted:
            self.active.add(task)
        try:
            for index in range(self.session_requests):
                if index and (getattr(self, "draining", False) or loop.time() + DEADLINE >= end):
                    break
                reuse = index + 1 < self.session_requests and loop.time() + 2 * DEADLINE < end
                if not await self._one(reader, writer, stream, session, admitted, reuse, index > 0):
                    break
        finally:
            self.active.discard(task)
            if session:
                session.close()
            writer.close()

    async def _one(self, reader, writer, stream, session, admitted, reuse, idle):
        metadata = dict(mode='monitor', protocol='h2' if stream else 'http/1.1', inspection='skipped',
                        gaps=['transport'], matches=[], policy_revision=self.monitor.revision)
        status, again = 503, False
        try:
            if not admitted:
                raise Refused(503)
            try:
                exchange = self.exchange(reader, writer, metadata, stream, session, reuse, idle)
                status, again = await asyncio.wait_for(exchange, DEADLINE)
            except IdleClose:
                return False
            except H2Error:
                raise Refused(400) from None
            except asyncio.TimeoutError:
                if idle and 'method' not in metadata and (not stream or stream.stream is None):
                    return False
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
        if admitted and not writer.is_closing():
            try:
                await asyncio.wait_for(writer.drain(), DEADLINE)
            except (OSError, asyncio.TimeoutError):
                writer.transport.abort()
                status, again = 499, False
        # A scheduler registers the actual client socket after TLS and before sending.
        # Ordinary clients cannot opt out of the audit log with a header.
        peers = getattr(self,'health_peers',None)
        receipt = peers.pop(writer.get_extra_info('peername'),None) if peers else None
        if receipt is not None and not receipt.done():
            receipt.set_result(dict(metadata,status=status))
        else:
            await self.record_request(dict(metadata, status=status))
        return again and not writer.is_closing()



class Gateway(SessionHandler):
    def __init__(self, directory, inventory, service, ca, *, identity=None, connections=None, session_requests=1, event_wal=False):
        inventory.require(admin=True)
        if connections is not None and (type(connections) is not int or not 1 <= connections <= MAX_CONNECTIONS):
            raise Invalid('Select between 1 and 200 simultaneous TLS connections.')
        if type(session_requests) is not int or not 1 <= session_requests <= MAX_REQUESTS_PER_CONNECTION:
            raise Invalid('Select between 1 and 4096 sequential requests per connection.')
        if type(event_wal) is not bool:
            raise Invalid('The event journal option must be explicit.')
        self.directory = directory
        self.journal = None
        self.event_wal = event_wal
        self.health_peers = {}
        self.connections = connections
        self.session_requests = session_requests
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
        self.traffic = Traffic(self)
        self.responder = None
        self.traffic_task = None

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
        self.prepare()
        try:
            return await self._listen(port)
        except BaseException:
            await self.stop_traffic_control()
            raise

    def prepare(self, *, shared=False):
        # A covering index keeps bounded retention off the full event table.
        self.inventory._db.execute("""CREATE INDEX IF NOT EXISTS request_window
            ON events(tenant,service,id) WHERE kind='request'""")
        self.tls.refresh()
        self.traffic.start(shared)
        self.generation, self.source_key = self.traffic.generation, self.traffic.key
        self.traffic_task = asyncio.create_task(self.expire_holds())

    async def expire_holds(self):
        while True:
            await asyncio.sleep(1)
            if self.traffic.holds:
                try:
                    self.traffic.tick()
                except (sqlite3.Error, Invalid):
                    # Each request independently checks expiry, even during audit outages.
                    self.lost_events += 1

    async def stop_traffic_control(self):
        if self.responder:
            await self.responder.close()
            self.responder = None
        if self.traffic_task:
            self.traffic_task.cancel()
            await asyncio.gather(self.traffic_task, return_exceptions=True)
            self.traffic_task = None
        self.traffic.close()

    async def response_app(self, info, port):
        if port is not None:
            from .response import ResponseApp
            app = ResponseApp(self.traffic)
            info['response'] = await app.start(port) + '/response'
            self.responder = app
        info['inbound_holds'] = len(self.traffic.holds)
        return info

    async def _listen(self, port):
        self.server = await asyncio.start_server(
            self.handle, '127.0.0.1', port, ssl=self.tls.context, ssl_handshake_timeout=5,
            limit=MAX_HEADERS, backlog=max(64, self.connections or MAX_ACTIVE), start_serving=False)
        self.port = self.server.sockets[0].getsockname()[1]
        if self.port == (self.origin.port or 443):
            self.server.close()
            await self.server.wait_closed()
            raise Invalid('Origin port collision. Choose a different lab port.')
        try:
            if self.event_wal:
                self.journal = RequestJournal(self.directory, self.inventory, self.service)
            await self.server.start_serving()
        except BaseException:
            self.server.close()
            await self.server.wait_closed()
            if self.journal:
                await self.journal.close()
                self.journal = None
            raise
        self.watcher = asyncio.create_task(self.tls.watch())
        self.inventory._db.execute('PRAGMA busy_timeout=25')
        if self.stage:
            self.maintenance = asyncio.create_task(self._expire())
        return dict(address='127.0.0.1', port=self.port, connections=self.connections or MAX_ACTIVE,
                    session_requests=self.session_requests,
                    journal=self.inventory._db.execute('PRAGMA journal_mode').fetchone()[0],
                    mode=self.stage.state.get('mode', 'monitor') if self.stage else 'monitor',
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
        await self.stop_traffic_control()
        if self.journal:
            await self.journal.close()
            self.lost_events += self.journal.lost
            self.journal = None
        self.inventory._db.execute('PRAGMA busy_timeout=5000')

    def record(self, kind, metadata):
        # Only allowlisted, locally generated fields reach SQLite. Retain the last
        # 1,000 gateway decisions per service, separately from the management history.
        try:
            with self.inventory._write():
                self.inventory._event(self.service, kind, {
                    **metadata, 'profile_revision': self.revision, 'lost_events': self.lost_events})
                if kind == 'request':
                    retain(self.inventory, self.service)
            self.lost_events = 0
        except (sqlite3.Error, Invalid):
            self.lost_events += 1

    async def record_request(self, metadata):
        self.traffic.observe(metadata, metadata.pop('_source_tag', None))
        if not self.journal:
            self.record('request', metadata)
            return not self.lost_events
        losses, self.lost_events = self.lost_events, 0
        return await self.journal.write(dict(metadata, profile_revision=self.revision, lost_events=losses))


async def serve(directory, inventory, service, ca, port, identity=None, *, connections=None, session_requests=1, event_wal=False,
                workers=1, response_port=None, health_interval=None):
    if health_interval is not None:
        from .health_watch import Watch, interval_seconds
        interval_seconds(health_interval)
        if workers not in (1,'1'):
            raise Invalid('Automatic health checks require a single worker.')
    if workers != 1:
        from .pool import serve_pool, worker_count
        count = worker_count(workers)
        if count > 1:
            return await serve_pool(directory, inventory, service, ca, port, count, response_port=response_port, identity=identity,
                                    connections=connections, session_requests=session_requests,
                                    event_wal=event_wal)
    gateway = Gateway(directory, inventory, service, ca, identity=identity,
                      connections=connections, session_requests=session_requests, event_wal=event_wal)
    watch = Watch(gateway,health_interval,emit=lambda event: print(json.dumps(event),flush=True)) if health_interval else None
    result = await gateway.start(port)
    try:
        if watch:
            await watch.start()
            result['health'] = watch.snapshot()
        print(json.dumps(await gateway.response_app(result, response_port)), flush=True)
        await gateway.server.serve_forever()
    finally:
        try:
            if watch:
                await watch.close()
        finally:
            await gateway.close()
