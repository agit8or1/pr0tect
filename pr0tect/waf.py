"""Bounded, fail-closed inspection before the live HTTPS upstream is connected."""
import asyncio
import time
import json
from pathlib import Path
import struct
import sys

from .transport import Refused


class Firewall:
    def __init__(self, root=Path('/'), **options):
        self.root = root
        self.options = options
        self.manifest = None
        self.failure = None
        self.spawned = self.rejected = 0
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
            proc.stdin.write(json.dumps(self.options).encode()+b'\n')
            manifest = await asyncio.wait_for(self.frame(proc,8*1024**2),12)
            self.verify(manifest)
            self.spawned += 1
        except BaseException:
            await self.retire(proc)
            raise
        return proc

    @staticmethod
    async def frame(proc,limit):
        n, = struct.unpack('!I',await proc.stdout.readexactly(4))
        if not 0<n<=limit:
            raise OSError('Invalid worker response')
        return json.loads(await proc.stdout.readexactly(n))

    def verify(self, manifest):
        if not manifest.get('ready') or manifest.get('errors'):
            self.failure = manifest
            raise OSError('; '.join(manifest.get('errors',[])) or 'Worker failed')
        if self.manifest and manifest!=self.manifest:
            self.failure = dict(errors=['Worker inventories disagree'])
            raise OSError('Worker inventories disagree')
        self.manifest = manifest
        self.failure = None

    @property
    def active(self):
        return sum(p.returncode is None for p in self.workers)

    def health(self):
        m = self.manifest or self.failure or {}
        return dict(settings=m.get('settings',{}),engine=m.get('engine'),package=m.get('package'),source=m.get('source'),
                    files=len(m['files']) if 'files' in m else None,
                    loaded=len(set(m.get('files',[])) & set(m.get('loaded',[]))) if self.manifest else None,
                    accepted_ids=len(m['accepted_ids']) if 'accepted_ids' in m else None,
                    parsed=len(m['ids']) if 'ids' in m else None,
                    ready=self.available and self.active==2 and not self.failure,
                    workers=self.active,restarts=max(0,self.spawned-2),
                    queue=max(0,self.waiting-self.active),rejected=self.rejected,
                    errors=(self.failure or {}).get('errors',[]))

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
        return (await self.inspect(req,peer,address,port))['blocked']

    async def inspect(self,req,peer,address,port):
        start = time.perf_counter()
        if not self.available or self.waiting >= 32:
            self.rejected += 1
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
            result = await asyncio.wait_for(self.frame(proc,65536),3)
            if type(result.get('blocked')) is not bool:
                raise Refused(503)
            self.pool.put_nowait(proc)
            proc = None
            return dict(result,waf_ms=round((time.perf_counter()-start)*1000,3))
        except (OSError, ValueError, asyncio.IncompleteReadError, TimeoutError):
            self.rejected += 1
            raise Refused(503) from None
        finally:
            self.waiting -= 1
            if proc:
                await self.retire(proc)
