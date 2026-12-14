import asyncio
import unittest

from pr0tect.relay import LOCAL
from pr0tect.profile import Invalid
from pr0tect.ssh_monitor import SSHMonitor


class SSHTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.queue = asyncio.Queue()
        def accept(reader,writer):
            self.queue.put_nowait(writer.get_extra_info('peername'))
            self.addCleanup(writer.close)
        self.server = await asyncio.start_server(accept,LOCAL,0)
        self.addCleanup(self.server.close)
        self.origin = self.server.sockets[0].getsockname()
        self.monitor = SSHMonitor(self.origin[1],allow=[LOCAL],limit=2,idle=4)
        await self.monitor.start()
        self.addAsyncCleanup(self.monitor.close)

    async def session(self):
        reader,writer = await asyncio.open_connection(LOCAL,self.monitor.port)
        self.addCleanup(writer.close)
        peer = await asyncio.wait_for(self.queue.get(),2)
        async with asyncio.timeout(2):
            while peer not in self.monitor.links:
                await asyncio.sleep(.001)
        return peer,self.monitor.reference(self.origin,peer)

    async def test_correlation(self):
        a,one = await self.session()
        b,two = await self.session()
        self.assertNotEqual(one,two)
        r,w = await asyncio.open_connection(LOCAL,self.monitor.port)
        self.addCleanup(w.close)
        self.assertEqual(await asyncio.wait_for(r.read(1),2),b'')
        self.assertEqual(self.monitor.stats['full'],1)
        for bad in ((self.origin,a,two,'authenticated'),((LOCAL,1),b,two,'rejected'),
                    (self.origin,a,one,'unexpected')):
            with self.assertRaises(Invalid):
                self.monitor.observe(*bad)
        self.monitor.observe(self.origin,b,two,'rejected')
        self.monitor.observe(self.origin,a,one,'authenticated')
        with self.assertRaises(Invalid):
            self.monitor.observe(self.origin,a,one,'authenticated')
        self.assertEqual(self.monitor.stats['authenticated'],1)
        self.assertEqual(self.monitor.stats['rejected'],1)

    async def test_unconfirmed_disconnect(self):
        peer,ref = await self.session()
        await self.monitor.close()
        self.assertEqual(self.monitor.stats['unknown'],1)
        self.assertFalse(self.monitor.pending or self.monitor.links)
        with self.assertRaises(Invalid):
            self.monitor.observe(self.origin,peer,ref,'authenticated')
