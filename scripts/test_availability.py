import asyncio
from contextlib import AsyncExitStack
from pathlib import Path
import tempfile
import unittest

from lab_support import Account
from pr0tect.availability import Pair, policy_id
from pr0tect.lab import HOST, rehearsal, request
from pr0tect.profile import Invalid
from pr0tect.relay import LOCAL, Relay


class PairTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        stack = await self.enterAsyncContext(AsyncExitStack())
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        async def node(name):
            path = home/name
            inv = stack.enter_context(Account(path).open())
            gw = await stack.enter_async_context(rehearsal(path,inv))
            link = Relay('tcp',gw.port,allow=[LOCAL],limit=32,idle=5)
            await link.start()
            stack.push_async_callback(link.close)
            return gw,link
        self.left = await node('left')
        self.right = await node('right')
        self.approved = policy_id(self.left[0])
        self.pair = Pair(self.left,self.right,self.approved)
        await self.pair.start()
        stack.push_async_callback(self.pair.close)
        self.trust = home/'roots.pem'
        self.trust.write_bytes(b'\n'.join(g.tls.public_root.read_bytes() for g,l in (self.left,self.right)))

    async def call(self):
        return await asyncio.to_thread(request,self.pair.port,self.trust,'POST','/preview',
                                       b'lab',{'Host':HOST},orderly=True)

    async def passes(self,node):
        status,_,body = await self.call()
        self.assertEqual((status,body),(200,b'lab'))
        latest = next(e['metadata'] for e in node[0].inventory.events('portal')['events']
                      if e['kind']=='request')
        self.assertEqual(latest['matches'],['WEB-001','WEB-002'])

    async def test_partition_restore(self):
        await self.passes(self.left)
        await self.left[1].close()
        await self.passes(self.right)
        await self.right[1].close()
        with self.assertRaises(OSError):
            await self.call()
        self.assertEqual(self.pair.stats['unavailable'],1)
        await self.right[1].start()
        await self.passes(self.right)
        await self.left[1].start()
        await self.passes(self.left)
        self.assertEqual((self.pair.stats['primary'],self.pair.stats['secondary']),(2,2))

    async def test_drift_and_node_loss(self):
        with self.assertRaises(Invalid):
            Pair(self.left,self.left,self.approved)
        with self.assertRaises(Invalid):
            Pair(self.left,self.right,'0'*64)
        left = self.left[0]
        snapshot = left.monitor.routes.copy()
        left.monitor.routes.clear()
        await self.passes(self.right)
        left.monitor.routes.update(snapshot)
        await self.passes(self.left)
        left.server.close()
        await left.server.wait_closed()
        await self.passes(self.right)
        self.assertEqual(self.pair.stats['secondary'],2)

    async def test_both_stale_and_certificate_isolation(self):
        self.trust.write_bytes(self.left[0].tls.public_root.read_bytes())
        await self.passes(self.left)
        await self.left[1].close()
        import ssl
        # The server also reports the expected client trust rejection in debug mode.
        loop = asyncio.get_running_loop()
        prior = loop.get_exception_handler()
        def expected_alert(loop,context):
            exc = context.get('exception')
            if isinstance(exc,ssl.SSLError) and exc.reason=='TLSV1_ALERT_UNKNOWN_CA':
                return
            if prior:
                prior(loop,context)
            else:
                loop.default_exception_handler(context)
        loop.set_exception_handler(expected_alert)
        self.addCleanup(loop.set_exception_handler,prior)
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.call()
        self.right[0].monitor.revision += 1
        with self.assertRaises(OSError):
            await self.call()
        self.assertEqual(self.pair.stats['unavailable'],1)

    async def test_concurrent_path_changes(self):
        from concurrent.futures import ThreadPoolExecutor
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=8))
        for turn in range(4):
            if turn==1:
                await self.left[1].close()
            elif turn==2:
                await self.left[1].start()
                await self.right[1].close()
            elif turn==3:
                await self.right[1].start()
            replies = await asyncio.gather(*(self.call() for _ in range(8)))
            self.assertTrue(all((status,body)==(200,b'lab') for status,_,body in replies))
        async with asyncio.timeout(3):
            while any(r.sessions for r in (self.pair,self.left[1],self.right[1])):
                await asyncio.sleep(.01)
        self.assertEqual((self.pair.stats['primary'],self.pair.stats['secondary']),(24,8))
        for r in (self.pair,self.left[1],self.right[1]):
            self.assertEqual(r.stats['errors'],0)
            self.assertEqual(r.stats['expired'],0)
