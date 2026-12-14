"""Bounded, fail-closed inspection before the live HTTPS upstream is connected."""
import asyncio
import json
from pathlib import Path
import struct
import sys

from .transport import Refused


class Firewall:
    def __init__(self, root=Path('/')):
        self.root = root
        self.pool = asyncio.Queue()
        self.workers = set()
        self.available = False
        self.waiting = 0
        self.lock = asyncio.Lock()

    async def spawn(self):
        proc = await asyncio.create_subprocess_exec(
            sys.executable,'-IB',str(Path(__file__).with_name('waf_worker.py')),str(self.root),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        self.workers.add(proc)
        try:
            if await asyncio.wait_for(proc.stdout.readexactly(1),8)!=b'R':
                raise OSError('WAF startup failed')
        except BaseException:
            await self.retire(proc)
            raise
        return proc

    async def retire(self,proc):
        self.workers.discard(proc)
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()

    async def start(self):
        async with self.lock:
            while len(self.workers)<2:
                self.pool.put_nowait(await self.spawn())
            self.available = True

    async def close(self):
        self.available = False
        await asyncio.gather(*(self.retire(p) for p in list(self.workers)))
        self.pool = asyncio.Queue()

    async def blocked(self,req,peer,address,port):
        if not self.available or self.waiting >= 32:
            raise Refused(503)
        self.waiting += 1
        proc = None
        try:
            if len(self.workers)<2:
                await self.start()
            proc = await asyncio.wait_for(self.pool.get(),2)
            h = req.head
            info = [peer,address,port,h.target.decode('latin1'),h.method.decode('ascii'),
                    [(k.decode('latin1'),v.decode('latin1')) for k,v in h.headers]]
            meta = json.dumps(info).encode()
            proc.stdin.write(struct.pack('!II',len(meta),len(req.body))+meta+req.body)
            await asyncio.wait_for(proc.stdin.drain(),2)
            result = await asyncio.wait_for(proc.stdout.readexactly(1),3)
            if result not in (b'A',b'B'):
                raise Refused(503)
            self.pool.put_nowait(proc)
            proc = None
            return result==b'B'
        except (OSError, asyncio.IncompleteReadError, TimeoutError):
            raise Refused(503) from None
        finally:
            self.waiting -= 1
            if proc:
                await self.retire(proc)
