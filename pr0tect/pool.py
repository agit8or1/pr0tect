"""Linux loopback monitor supervisor. New sockets move once, before any TLS read."""
import asyncio
from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field
import json
import multiprocessing
import os
import secrets
import signal
import socket
import sys
import time

from . import sizing, worker
from .gateway import Gateway, MAX_ACTIVE
from .identity import read_file
from .journal import MAX_PENDING, RequestJournal
from .monitor import RULE_DIGEST
from .profile import Invalid

MAX_WORKERS = 128
HEARTBEAT_TIMEOUT = 15
RESTART_LIMIT = 3
DRAIN_SECONDS = 12


def worker_count(option):
    if option == 'auto':
        limits = sizing.hardware()
        if not limits:
            return 1
        return max(1, min(MAX_WORKERS, limits['cpu'] // 4, limits['ram'] // 8))
    if isinstance(option, str) and option.isascii() and option.isdecimal() and len(option) <= 3:
        option = int(option)
    if type(option) is not int or not 1 <= option <= MAX_WORKERS:
        raise Invalid('Choose 1 to 128 workers or auto.')
    return option


@dataclass
class Slot:
    number: int
    channel: socket.socket | None = None
    process: object = None
    ready: bool = False
    tls_revision: int = 0
    generation: int = 0
    active: int = 0
    accepted: int = 0
    committed: int = 0
    interrupted: int = 0
    outage_start: float | None = None
    last_recovery_ms: int | None = None
    recoveries: int = 0
    crashes: deque = field(default_factory=deque)
    pending: set = field(default_factory=set)
    sending: asyncio.Lock = field(default_factory=asyncio.Lock)

    def pending_audits(self):
        # Count received metadata whose supervisor task has not settled.
        # This does not count requests that never reached the supervisor.
        return sum(not task.done() for task in self.pending)

    def status(self):
        return dict(worker=self.number, generation=self.generation, ready=self.ready, active=self.active,
                    tls_revision=self.tls_revision,
                    accepted=self.accepted, committed=self.committed, pending_audits=self.pending_audits(),
                    interrupted=self.interrupted,
                    recoveries=self.recoveries, last_recovery_ms=self.last_recovery_ms)


class Pool:
    """One immutable route and policy snapshot, one rate authority, one audit writer."""
    def __init__(self, directory, inventory, service, ca, workers, **options):
        self.count = worker_count(workers)
        self.pool_id = secrets.token_hex(12)
        if (not sys.platform.startswith('linux') or not hasattr(socket, 'send_fds')
                or not hasattr(os, 'memfd_create')):
            raise Invalid('Multi-process mode requires Linux descriptor passing and sealed memory files.')
        self.gateway = Gateway(directory, inventory, service, ca, **options)
        self.gateway.tls.shared = True
        self.tls_revision = 0
        self.fingerprint = None
        self.ca = read_file(ca)
        self.slots = [Slot(i+1) for i in range(self.count)]
        self.order = deque(self.slots)
        self.limit = self.gateway.connections or MAX_ACTIVE
        self.tasks = []
        self.listener = self.acceptor = self.maintenance = None
        self.closing = self.started = False
        self.changed = asyncio.Event()
        self.failed = asyncio.Event()
        self.writes = asyncio.Semaphore(MAX_PENDING)
        self.rejected = self.write_errors = self.inspection_gaps = self.unexpected = 0

    def status(self):
        return dict(pool_id=self.pool_id, workers=self.count, inbound_holds=len(self.gateway.traffic.holds), ready=sum(s.ready for s in self.slots),
                    tls_revision=self.tls_revision, tls_sha256=self.fingerprint,
                    connections_per_worker=self.limit, connection_limit=self.count*self.limit,
                    recoveries=sum(s.recoveries for s in self.slots),
                    interrupted=sum(s.interrupted for s in self.slots),
                    rejected=self.rejected, write_errors=self.write_errors, gaps=self.inspection_gaps,
                    pending_audits=sum(s.pending_audits() for s in self.slots),
                    findings=self.unexpected, slots=[s.status() for s in self.slots])

    def _check_task(self, task):
        if not self.closing and (task.cancelled() or task.exception() or task in self.tasks):
            self.failed.set()
            self.changed.set()

    def _task(self, coroutine):
        task = asyncio.create_task(coroutine)
        task.add_done_callback(self._check_task)
        return task

    async def ready(self, timeout=60):
        async def wait():
            while True:
                self.changed.clear()
                if self.failed.is_set() or self.closing:
                    raise Invalid('Gateway worker unavailable.')
                if all(s.ready for s in self.slots):
                    return
                await self.changed.wait()
        try:
            await asyncio.wait_for(wait(), timeout)
        except asyncio.TimeoutError:
            raise Invalid('Gateway workers timed out during startup.') from None

    async def start(self, port=0):
        gw = self.gateway
        if type(port) is not int or not 0 <= port <= 65535 or port == (gw.origin.port or 443):
            raise Invalid('Select a valid lab port distinct from the origin.')
        if self.listener or self.closing:
            raise Invalid('This pool has already been started.')
        try:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind(('127.0.0.1', port))
            self.listener.setblocking(False)
            self.port = self.listener.getsockname()[1]
            if self.port == (gw.origin.port or 443):
                raise Invalid('Origin port collision.')
            gw.prepare(shared=True)
            gw.inventory._db.execute("""CREATE INDEX IF NOT EXISTS worker_history
                ON events(tenant,service,id) WHERE kind IN ('worker_exit','worker_recovered')""")
            tls = gw.tls
            self.fingerprint = tls.status()['sha256']
            self.tls_revision = 1
            self.config = worker.Config(gw.host, self.port, gw.origin, self.ca, gw.revision,
                                        gw.inventory.show(gw.service, gw.monitor.revision, policy=True),
                                        RULE_DIGEST, self.limit, gw.session_requests,
                                        gw.generation, gw.source_key)
            gw.journal = RequestJournal(gw.directory, gw.inventory, gw.service, enable_wal=gw.event_wal)
            self.tasks = [self._task(self._supervise(s)) for s in self.slots]
            await self.ready()
            self.listener.listen(min(4096, max(128, self.count*self.limit)))
            self.started = True
            self.acceptor = self._task(self._accept())
            self.maintenance = self._task(self._watch())
            return dict(address='127.0.0.1', port=self.port, mode='monitor',
                        session_requests=gw.session_requests, policy_revision=gw.monitor.revision,
                        profile_revision=gw.revision, journal=gw.inventory._db.execute('PRAGMA journal_mode').fetchone()[0],
                        **tls.status(), **self.status())
        except BaseException:
            await self.close()
            raise

    async def _accept(self):
        loop = asyncio.get_running_loop()
        while not self.closing:
            await asyncio.sleep(0)
            client, _ = await loop.sock_accept(self.listener)
            with client:
                # During certificate rotation there may briefly be no eligible
                # workers. Keep at most this one socket outside the listen queue.
                while not any(s.ready for s in self.slots):
                    if self.closing:
                        return
                    self.changed.clear()
                    await self.changed.wait()
                # Rotate ties. A stalled handshake and a live TLS session each occupy a slot.
                candidates = (s for s in self.order if s.ready and s.active < self.limit)
                slot = min(candidates, key=lambda s: s.active, default=None)
                if slot is None:
                    self.rejected += 1
                    continue
                self.order.remove(slot)
                self.order.append(slot)
                try:
                    socket.send_fds(slot.channel, [b'client'], [client.fileno()])
                except OSError:
                    self.rejected += 1
                    continue
                slot.active += 1
                slot.accepted += 1

    def _send_identity(self, slot):
        # A private seqpacket message transfers references to sealed files.
        # No secret is serialized in the spawn config, status or event log.
        until = self.gateway.tls.valid_until
        payload = worker.packet('tls', self.tls_revision, [self.fingerprint,
                                                          until.timestamp() if until else None])
        socket.send_fds(slot.channel, [payload], self.gateway.tls.snapshot.fds)

    def refresh_identity(self, *, rotate=False):
        if not self.started or self.closing:
            raise Invalid('The worker pool is not running.')
        tls = self.gateway.tls
        previous = tls.snapshot
        status = tls.refresh(rotate=rotate)
        if tls.snapshot is not previous:
            self.fingerprint = status['sha256']
            self.tls_revision += 1
            for slot in self.slots:
                slot.ready = False
                if slot.channel:
                    try:
                        self._send_identity(slot)
                    except OSError:
                        slot.process.terminate()
        return status

    async def _watch(self):
        while True:
            await asyncio.sleep(60)
            # An invalid replacement leaves the existing, time-limited context alone.
            with suppress(Invalid):
                self.refresh_identity()

    @staticmethod
    async def _reply(slot, channel, number, value):
        # asyncio only permits one outstanding socket writer per descriptor.
        # No reply may be silently dropped on a temporarily full channel.
        async with slot.sending:
            if channel is slot.channel:
                await asyncio.wait_for(asyncio.get_running_loop().sock_sendall(
                    channel, worker.packet('receipt', number, value)), 5)

    async def _audit(self, slot, channel, number, event):
        try:
            ok = await self.gateway.record_request(dict(event, worker=slot.number, generation=slot.generation))
            if ok:
                slot.committed += 1
            else:
                self.write_errors += 1
            self.inspection_gaps += bool(event['gaps'])
            self.unexpected += bool(event['matches'])
            try:
                await self._reply(slot, channel, number, ok)
            except (OSError, asyncio.TimeoutError):
                if channel is slot.channel:
                    slot.process.terminate()
        finally:
            self.writes.release()

    def _lifecycle(self, slot, kind, **fields):
        self.gateway.record(kind, dict(pool_id=self.pool_id, worker=slot.number,
                                       generation=slot.generation, policy_revision=self.gateway.monitor.revision,
                                       **fields))
        if self.gateway.lost_events:
            self.write_errors += 1

    async def _read(self, slot):
        channel = slot.channel
        loop = asyncio.get_running_loop()
        while True:
            raw = await asyncio.wait_for(loop.sock_recv(channel, 16384), HEARTBEAT_TIMEOUT if slot.ready else 60)
            if not raw:
                return
            kind, *args = json.loads(raw)
            if kind == 'ready':
                revision, fingerprint = args
                slot.ready = (not self.closing and revision == self.tls_revision
                              and fingerprint == self.fingerprint)
                if slot.ready:
                    slot.tls_revision = revision
                if slot.ready and slot.outage_start is not None:
                    # Include cleanup and retries. Ordinary identity refreshes do
                    # not mark a worker recovery or reset the measured interval.
                    slot.last_recovery_ms = round((time.monotonic() - slot.outage_start) * 1000)
                    slot.outage_start = None
                    slot.recoveries += 1
                    self._lifecycle(slot, 'worker_recovered', recovery_ms=slot.last_recovery_ms)
                self.changed.set()
            elif kind == 'released':
                if slot.active < 1:
                    raise Invalid('Worker credit mismatch.')
                slot.active -= 1
            elif kind == 'traffic':
                number, request = args
                await self._reply(slot, channel, number, self.gateway.traffic.decision(request))
            elif kind == 'rate':
                number, route = args
                checks = self.gateway.monitor.rate_checks(route.encode() if route else None)
                await self._reply(slot, channel, number, checks)
            elif kind == 'audit':
                number, event = args
                await self.writes.acquire()
                task = self._task(self._audit(slot, channel, number, event))
                slot.pending.add(task)
                task.add_done_callback(slot.pending.discard)
            elif kind == 'identity_error':
                self.gateway.record('upstream_identity_mismatch', dict(worker=slot.number))
            elif kind != 'alive':
                raise Invalid('Unknown worker message.')

    async def _supervise(self, slot):
        ctx = multiprocessing.get_context('spawn')
        while not self.closing:
            parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
            parent.setblocking(False)
            slot.generation += 1
            process = ctx.Process(target=worker.main, name='gateway-'+str(slot.number),
                                  args=(child, self.config), daemon=True)
            with parent:
                with child:
                    process.start()
                slot.process, slot.channel = process, parent
                try:
                    slot.tls_revision = 0
                    self._send_identity(slot)
                    await self._read(slot)
                except (asyncio.TimeoutError, OSError, Invalid, ValueError):
                    pass
                finally:
                    if not self.closing and slot.outage_start is None:
                        slot.outage_start = time.monotonic()
                    slot.ready = False
                    slot.channel = None
                    self.changed.set()
                    if slot.pending:
                        await asyncio.gather(*list(slot.pending), return_exceptions=True)
                    parent.close()
                    await self._reap(process)
            interrupted = slot.active
            slot.interrupted += interrupted
            slot.active = 0
            if self.closing and not interrupted:
                return
            self._lifecycle(slot, 'worker_exit', interrupted=interrupted,
                            audit_gap_possible=bool(interrupted))
            if self.closing:
                return
            now = time.monotonic()
            while slot.crashes and slot.crashes[0] < now-60:
                slot.crashes.popleft()
            slot.crashes.append(now)
            if not self.started or len(slot.crashes) > RESTART_LIMIT:
                raise Invalid('Gateway worker startup or restart limit reached.')
            await asyncio.sleep(.15 * 2**(len(slot.crashes)-1))

    @staticmethod
    async def _reap(process):
        await asyncio.to_thread(process.join, 1)
        if process.is_alive():
            process.kill()
            await asyncio.to_thread(process.join)
        process.close()

    async def close(self):
        if self.closing:
            return
        self.closing = True
        self.changed.set()
        background = [t for t in (self.acceptor, self.maintenance) if t]
        for task in background:
            task.cancel()
        if self.listener:
            self.listener.close()
        await asyncio.gather(*background, return_exceptions=True)
        for slot in self.slots:
            if slot.channel:
                with suppress(OSError):
                    slot.channel.send(b'drain')
        if self.tasks:
            _, pending = await asyncio.wait(self.tasks, timeout=DRAIN_SECONDS if self.started else 1)
            if pending:
                # Let the supervisors observe EOF, account for interrupted sessions
                # and reap every child, including any already in the cleanup path.
                for slot in self.slots:
                    if slot.channel and slot.process.is_alive():
                        with suppress(ProcessLookupError):
                            slot.process.kill()
            await asyncio.gather(*self.tasks, return_exceptions=True)
        await self.gateway.stop_traffic_control()
        if self.gateway.tls.snapshot is not None:
            self.gateway.tls.snapshot.close()
            self.gateway.tls.snapshot = None
        if self.gateway.journal:
            await self.gateway.journal.close()
            self.gateway.journal = None


async def serve_pool(directory, inventory, service, ca, port, count, *, response_port=None, **options):
    pool = Pool(directory, inventory, service, ca, count, **options)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    loop.add_signal_handler(signal.SIGUSR1, lambda: print(json.dumps(pool.status()), flush=True))
    try:
        info = await pool.start(port)
        print(json.dumps(await pool.gateway.response_app(info, response_port)), flush=True)
        waits = [asyncio.create_task(event.wait()) for event in (stop, pool.failed)]
        try:
            await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            if pool.failed.is_set():
                raise Invalid('Worker pool unavailable. Listener stopped.')
        finally:
            for task in waits:
                task.cancel()
            await asyncio.gather(*waits, return_exceptions=True)
    finally:
        await pool.close()
        loop.remove_signal_handler(signal.SIGUSR1)
        loop.remove_signal_handler(signal.SIGTERM)
    return pool.status()
