"""Spawned Linux gateway worker. Only the supervisor owns the listener and audit store."""
import asyncio
import hashlib
import json
import os
import signal
import socket
from contextlib import suppress
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import SplitResult

from cryptography import x509

from .gateway import SessionHandler
from .identity import read_file, verify_server
from .monitor import Monitor, RULE_DIGEST
from .profile import Invalid
from .store import utcnow
from .transport import MAX_HEADERS


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    origin: SplitResult
    origin_ca: bytes
    revision: int
    policy: dict
    rules: str
    connections: int
    session_requests: int
    chain: Path
    key: Path | None
    roots: Path


def packet(*values):
    return json.dumps(values, separators=(',', ':'), allow_nan=False).encode()


class WorkerTLS:
    def __init__(self, config):
        self.config = config
        self.active = None

    def load(self, fingerprint):
        cfg = self.config
        # The parent is the only issuer. Re-verify the actual context, including
        # the key used in a handshake, before acknowledging this generation.
        read_file(cfg.key or cfg.chain, secret=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        ctx.load_cert_chain(cfg.chain, cfg.key, password=lambda: b'')
        der = verify_server(ctx, cfg.host, read_file(cfg.roots))
        if hashlib.sha256(der).hexdigest() != fingerprint:
            raise Invalid('Worker identity does not match the supervisor.')
        cert = x509.load_der_x509_certificate(der)

        def select(connection, name, initial):
            if not name or name.lower() != cfg.host:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            if not cert.not_valid_before_utc <= utcnow() < cert.not_valid_after_utc:
                return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
            return None

        ctx.sni_callback = select
        self.active = cert, ctx


class Worker(SessionHandler):
    def __init__(self, channel, cfg):
        if cfg.rules != RULE_DIGEST:
            raise Invalid('Different ruleset in spawned worker.')
        self.channel = channel
        self.tls = WorkerTLS(cfg)
        self.host, self.port, self.origin = cfg.host, cfg.port, cfg.origin
        self.revision = cfg.revision
        self.trust = ssl.create_default_context(cadata=cfg.origin_ca.decode('ascii'))
        self.trust.set_alpn_protocols(['http/1.1'])
        self.monitor = Monitor(cfg.policy)
        self.stage = None
        self.connections = cfg.connections
        self.session_requests = cfg.session_requests
        self.active, self.sessions = set(), set()
        self.draining = False
        self.pending = {}
        self.sequence = 0
        self.loop = asyncio.get_running_loop()
        self.finished = self.loop.create_future()
        self.transmit = asyncio.Lock()

    async def send(self, *values):
        async with self.transmit:
            await self.loop.sock_sendall(self.channel, packet(*values))

    async def request(self, kind, payload):
        self.sequence += 1
        number = self.sequence
        receipt = self.pending[number] = self.loop.create_future()
        try:
            await self.send(kind, number, payload)
            return await asyncio.wait_for(receipt, 15)
        finally:
            self.pending.pop(number, None)

    async def inspect_request(self, request, peer):
        if not (self.monitor.service_rate or self.monitor.route_rates):
            return await super().inspect_request(request, peer)
        head = request.head
        path = head.target.partition(b'?')[0]
        # Never forward an unrecognized target, query, body or raw client header.
        route = path.decode('ascii') if path in self.monitor.route_rates else None
        rates = await self.request('rate', route)
        return self.monitor.inspect(head.method, head.target, head.headers, len(request.body),
                                    peer, body=request.body, rates=rates)

    async def record_request(self, metadata):
        return await self.request('audit', metadata)

    def record(self, kind, metadata):
        if kind == 'upstream_identity_mismatch':
            with suppress(BlockingIOError):
                self.channel.send(packet('identity_error'))

    async def session(self, client):
        writer = None
        try:
            reader = asyncio.StreamReader(limit=MAX_HEADERS)
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await self.loop.connect_accepted_socket(
                lambda: protocol, client, ssl=self.tls.active[1], ssl_handshake_timeout=5)
            writer = asyncio.StreamWriter(transport, protocol, reader, self.loop)
            await self.handle(reader, writer)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            if writer:
                writer.close()
            else:
                client.close()
            await self.send('released')

    def complete(self, task):
        self.sessions.discard(task)
        if self.finished.done():
            return
        if not task.cancelled() and task.exception():
            self.finished.set_exception(task.exception())
        elif self.draining and not self.sessions:
            self.finished.set_result(None)

    def receive(self):
        try:
            raw, fds, flags, _ = socket.recv_fds(self.channel, 1024, 1, socket.MSG_CMSG_CLOEXEC)
        except BlockingIOError:
            return
        except OSError:
            self.stop()
            return
        try:
            if not raw:
                self.stop()
            elif raw == b'client' and not self.draining and len(fds) == 1 and len(self.sessions) < self.connections:
                client = socket.socket(fileno=fds.pop())
                client.setblocking(False)
                task = self.loop.create_task(self.session(client))
                self.sessions.add(task)
                task.add_done_callback(self.complete)
            elif raw == b'drain':
                self.draining = True
                if not self.sessions:
                    self.stop()
            else:
                kind, key, value = json.loads(raw)
                if kind == 'receipt':
                    waiter = self.pending.get(key)
                    if waiter and not waiter.done():
                        waiter.set_result(value)
                elif kind == 'tls':
                    self.tls.load(value)
                    self.channel.send(packet('ready', value))
                else:
                    raise Invalid('Unexpected supervisor command.')
        except Exception as error:
            if not self.finished.done():
                self.finished.set_exception(error)
        finally:
            for fd in fds:
                os.close(fd)

    def stop(self):
        if not self.finished.done():
            self.finished.set_result(None)

    async def heartbeat(self):
        while True:
            await asyncio.sleep(2)
            await self.send('alive')

    async def run(self, fingerprint):
        self.tls.load(fingerprint)
        self.loop.add_reader(self.channel, self.receive)
        pulse = self.loop.create_task(self.heartbeat())
        try:
            await self.send('ready', fingerprint)
            await self.finished
        finally:
            self.loop.remove_reader(self.channel)
            pulse.cancel()
            tasks = list(self.sessions)
            for task in tasks:
                task.cancel()
            await asyncio.gather(pulse, *tasks, return_exceptions=True)


def main(channel, config, fingerprint):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    channel.setblocking(False)

    async def run():
        await Worker(channel, config).run(fingerprint)

    with channel:
        try:
            asyncio.run(run())
        except Exception:
            # The supervisor reports the failed slot without printing private paths.
            raise SystemExit(1) from None
