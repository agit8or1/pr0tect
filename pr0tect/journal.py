"""Single writer for a private gateway workspace. Only allowlisted metadata enters the queue."""
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import os
import sqlite3

from .profile import Invalid
from .store import Inventory, _connection, stamp, utcnow

MAX_PENDING = 256
BATCH = 32


def retain(inv, service):
    inv._db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='request'
        AND id <= (SELECT id FROM events WHERE tenant=? AND service=? AND kind='request'
                   ORDER BY id DESC LIMIT 1 OFFSET 1000)""", (inv.tenant, service)*2)


class RequestJournal:
    """The event loop owns the queue. All writes run on one dedicated SQLite connection."""
    def __init__(self, directory, inv, service, *, enable_wal=True):
        db = inv._db
        filename = db.execute('PRAGMA database_list').fetchone()[2]
        if not filename or not os.path.samefile(directory / 'inventory.sqlite3', filename):
            raise Invalid('The audit store must match the approved private workspace.')
        inv.require(admin=True)
        if enable_wal and db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
            raise Invalid('Write-ahead logging is unavailable for this workspace.')
        db.execute('PRAGMA synchronous=FULL')
        self.service = service
        self.queue = deque()
        self.draining = None
        self.lost = 0
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix='pr0tect-journal')
        try:
            self.pool.submit(self._open, directory, inv.tenant, inv.user).result(timeout=10)
        except BaseException:
            self.pool.shutdown()
            raise

    def _open(self, directory, tenant, user):
        self.link = _connection(directory)
        db = self.link.__enter__()
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA busy_timeout=25')
            self.inv = Inventory(db, tenant, user)
            self.inv.require(admin=True)
        except BaseException:
            self.link.__exit__(None, None, None)
            raise

    def _commit(self, batch, losses):
        with self.inv._write():
            for i, (at, event) in enumerate(batch):
                self.inv._event(self.service, 'request',
                                dict(event, lost_events=event['lost_events'] + (losses if i == 0 else 0)),
                                at=at)
            retain(self.inv, self.service)

    async def _drain(self):
        loop = asyncio.get_running_loop()
        while self.queue:
            batch = [self.queue.popleft() for _ in range(min(len(self.queue), BATCH))]
            rows = [(at, item) for at, item, _ in batch]
            losses, self.lost = self.lost, 0
            try:
                await loop.run_in_executor(self.pool, self._commit, rows, losses)
                ok = True
            except (sqlite3.Error, Invalid, OSError):
                self.lost += len(rows) + losses + sum(item['lost_events'] for _, item in rows)
                ok = False
            for _, _, receipt in batch:
                if not receipt.done():
                    receipt.set_result(ok)

    async def write(self, metadata):
        if len(self.queue) >= MAX_PENDING:
            self.lost += 1 + metadata['lost_events']
            return False
        receipt = asyncio.get_running_loop().create_future()
        self.queue.append((stamp(utcnow()), metadata, receipt))
        if not self.draining or self.draining.done():
            self.draining = asyncio.create_task(self._drain())
        return await asyncio.shield(receipt)

    async def close(self):
        try:
            if self.draining:
                await self.draining
            await asyncio.get_running_loop().run_in_executor(self.pool, self.link.__exit__, None, None, None)
        finally:
            self.pool.shutdown()
