"""A passive loopback HTTPS decoy with no upstream, login form or executable content."""
import asyncio
import json
import sqlite3
from contextlib import suppress

import h11

from .certificates import LabTLS, lab_name
from .evidence import Evidence
from .profile import Invalid
from .transport import MAX_HEADERS, Refused, read_request

LIMIT = 8
ADDRESS = '127.0.0.1'


class Honeypot:
    def __init__(self, inventory, service, tls):
        self.evidence = Evidence(inventory, service)
        record = inventory.show(service)
        if (not record['approved_sha256'] or record['review']['missing'] or tls.service != service
                or tls.inventory is not inventory or tls.hostname != record['profile']['hostname']):
            raise Invalid('A scoped, approved lab service is required.')
        self.host = lab_name(record['profile']['hostname'])
        self.tls = tls
        self.active = set()
        self.dropped = 0
        self.server = None

    async def start(self, port=0):
        if self.server or type(port) is not int or not 0 <= port <= 65535:
            raise Invalid('Choose an available decoy port.')
        self.evidence.inventory.require(admin=True)
        self.server = await asyncio.start_server(self.handle, ADDRESS, port, ssl=self.tls.context,
                                                 ssl_handshake_timeout=3, limit=MAX_HEADERS, backlog=16)
        self.port = self.server.sockets[0].getsockname()[1]
        return dict(address=ADDRESS, port=self.port, service=self.evidence.scope[1], reporting=False)

    async def handle(self, reader, writer):
        if not self.server or len(self.active) >= LIMIT:
            self.dropped += 1
            writer.close()
            return
        task = asyncio.current_task()
        self.active.add(task)
        try:
            message = None
            try:
                _, message = await asyncio.wait_for(read_request(reader, writer, self.host, self.port), 3)
                status = 404
            except Refused as exc:
                status = exc.status
            except (OSError, asyncio.TimeoutError, h11.ProtocolError, ValueError):
                status = 400
            try:
                peer = writer.get_extra_info('peername')
                self.evidence.capture(peer[0] if peer else 'unknown', message, status, self.dropped)
                self.dropped = 0
            except (sqlite3.Error, Invalid):
                self.dropped += 1
            # All responses are empty. Never reflect request data or contact another service.
            writer.write(f'HTTP/1.1 {status} Response\r\nCache-Control: no-store\r\n'
                         'Content-Length: 0\r\nConnection: close\r\n\r\n'.encode())
            await asyncio.wait_for(writer.drain(), 2)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.active.discard(task)
            writer.close()

    async def stop(self):
        if self.server:
            server, self.server = self.server, None
            server.close()
            tasks = list(self.active)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await server.wait_closed()


async def serve(directory, inventory, service, port):
    inventory.require(admin=True)
    tls = LabTLS(directory, inventory, service)
    pot = Honeypot(inventory, service, tls)
    tls.refresh()
    print(json.dumps(await pot.start(port)), flush=True)
    watcher = asyncio.create_task(tls.watch())
    try:
        await pot.server.serve_forever()
    finally:
        watcher.cancel()
        with suppress(asyncio.CancelledError):
            await watcher
        await pot.stop()
