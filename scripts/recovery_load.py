"""Local signed rollback during synthetic HTTPS traffic. No external targets."""
import asyncio
import json
import ssl
import time
import unittest

from capacity_lab import Client, ObservedGateway, Shape, traffic
from lab_support import save
from pilot_support import Canary
from pr0tect.certificates import LabTLS
from pr0tect.coverage import fingerprint
from pr0tect.gateway import MAX_CONNECTIONS
from pr0tect.lab import ORIGIN, echo, profile
from pr0tect.rollout import Stage
from pr0tect.store import stamp, utcnow

# Keep one of the gateway's 200 slots available for the changing control route.
LOAD = Shape(4,8,MAX_CONNECTIONS-1,260)


async def wait_for_rollback_progress(gateway, protocol, threshold, *, timeout=15):
    """Record a failed threshold without inventing a rollback measurement."""
    start = time.perf_counter()
    try:
        async with asyncio.timeout(timeout):
            while gateway.seen < threshold:
                await asyncio.sleep(.01)
    except TimeoutError:
        # Fixed aggregate fields only. This is an incomplete workload, not a
        # recovery result; no rollback or later audit integrity is inferred.
        counters = gateway.report()
        print(json.dumps(dict(at=stamp(utcnow()), protocol=protocol,
                              phase='before-rollback', status='timeout',
                              required=threshold,
                              elapsed_ms=round((time.perf_counter()-start)*1000, 3),
                              **{k: counters[k] for k in
                                 ('observed', 'connections', 'errors', 'gaps', 'lost')})),
              flush=True)
        raise


class RecoveryLoad(Canary,unittest.IsolatedAsyncioTestCase):
    async def start(self):
        save(self.inv,profile(ORIGIN,8443))
        issuer = LabTLS(self.state,self.inv,'origin')
        issuer.refresh()
        origin = await asyncio.start_server(echo,'127.0.0.1',0,ssl=issuer.context,backlog=256)
        self.addAsyncCleanup(origin.wait_closed)
        self.addCleanup(origin.close)
        self.prepare(origin.sockets[0].getsockname()[1])
        self.ca = issuer.public_root
        self.gateway = ObservedGateway(self.state,self.inv,'portal',self.ca,
            connections=MAX_CONNECTIONS,session_requests=4096,event_wal=True)
        self.stage = Stage(self.inv,'portal',self.trust)
        self.token = self.bundle()
        self.stage.monitor(self.token)
        self.gateway.attach(self.stage)
        self.gateway.reset()
        await self.gateway.start()
        self.addAsyncCleanup(self.gateway.close)
        self.clock = utcnow()
        for verb in ('GET','POST'):
            self.assertEqual((await self.call(verb))[0],200)
        await self.settled(2,0)
        until = self.deadline()
        self.stage.promote(fingerprint([self.stage.summary(),until]),until)
        self.assertEqual((await self.call())[0],403)
        await self.settled(3,0)

    async def settled(self,requests,connections):
        async with asyncio.timeout(10):
            while self.gateway.seen<requests or len(self.gateway.active)!=connections:
                await asyncio.sleep(.01)
        self.assertEqual(self.gateway.seen,requests)
        self.assertEqual(self.gateway.lost,0)

    async def exercise(self,protocol):
        # Match the normal command-line event loop instead of unittest debug tracing.
        asyncio.get_running_loop().set_debug(False)
        await self.start()
        context = ssl.create_default_context(cafile=self.ca)
        context.set_alpn_protocols([protocol])
        clients = []
        try:
            for start in range(0,LOAD.connections,10):
                clients.extend(await asyncio.gather(*(Client.connect(self.gateway.port,context,protocol)
                    for _ in range(min(10,LOAD.connections-start)))))
            await traffic(clients,2,LOAD)
            await self.settled(3+2*LOAD.rate,LOAD.connections)
            self.gateway.reset()
            async with asyncio.TaskGroup() as group:
                load = group.create_task(traffic(clients,10,LOAD))
                await wait_for_rollback_progress(self.gateway, protocol, 5*LOAD.rate)
                self.assertEqual((await self.call())[0],403)
                async with asyncio.timeout(5):
                    while len(self.gateway.active)>LOAD.connections:
                        await asyncio.sleep(.001)
                self.assertFalse(load.done())
                before = self.gateway.seen
                start = time.perf_counter()
                self.stage.rollback(self.token['data']['digest'],'false-positive')
                restored = await self.call()
                seconds = time.perf_counter()-start
                self.assertEqual((restored[0],restored[2]),(200,b'lab response'))
                self.assertLess(seconds,30)
                self.assertFalse(load.done())
                after = self.gateway.seen
            result = load.result()
            await self.settled(result['requests']+2,LOAD.connections)
            counters = self.gateway.report()
            self.assertEqual(counters['errors'],1)  # Expected control denial.
            self.assertEqual(counters['gaps'],0)
            self.assertGreater(counters['observed'],after)
            self.assertEqual(self.stage.state['mode'],'quarantined')
            print(json.dumps(dict(at=stamp(utcnow()),protocol=protocol,background=result['requests'],
                connections=counters['connections'],rate=result['rate'],seconds=result['seconds'],
                on_time=result['on_time'],window_completions=result['window_completions'],observed=counters['observed'],
                lost=counters['lost'],gaps=counters['gaps'],before=before,after=after,
                control=[403,200],rollback_ms=round(seconds*1000,3))),flush=True)
        finally:
            for client in clients:
                client.writer.close()
            await asyncio.gather(*(c.writer.wait_closed() for c in clients),return_exceptions=True)

    async def test_http1(self):
        await self.exercise('http/1.1')

    async def test_http2(self):
        await self.exercise('h2')


if __name__ == '__main__':
    unittest.main()
