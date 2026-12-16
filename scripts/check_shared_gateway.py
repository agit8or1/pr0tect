"""Bounded, isolated throughput smoke check for the managed two-tenant HTTPS path."""
import asyncio
import json
import os
import resource
import ssl
import statistics
import time
import unittest
from pathlib import Path

import test_customers


class Measurements(test_customers.Tenants):
    async def measure(self):
        self.http_only=True
        self.cfg['rate']=500
        firewall=self.app.firewall
        self.routes.firewall=firewall
        self.routes.settings=self.app.settings
        self.addAsyncCleanup(firewall.close)
        await firewall.start()
        self.app.settings.load_catalog(manifest=firewall.manifest)
        endpoints=[]
        for name,cfg,expected in [('a',self.cfg,b'ok'),('b',await self.second(),b'second')]:
            item=await self.add(dict(cfg,route=dict(network=name)))
            endpoints.append((item,ssl.create_default_context(cadata=item.c['cert']),expected))
        self.assertIs(endpoints[0][0].server,endpoints[1][0].server)
        self.received.clear()
        self.extra=0

        async def get(i):
            item,ctx,expected=endpoints[i%2]
            start=time.perf_counter()
            reader,writer=await asyncio.open_connection(item.bind,item.c['port'],ssl=ctx,
                                                        server_hostname=item.c['host'])
            try:
                writer.write(('GET / HTTP/1.1\r\nHost: '+item.c['host']+
                             '\r\nUser-Agent: test-client\r\nAccept: */*\r\n\r\n').encode())
                await writer.drain()
                response=await asyncio.wait_for(reader.read(16384),8)
                self.assertTrue(response.endswith(expected),response[:120])
                return (time.perf_counter()-start)*1000
            finally:
                writer.close()

        latencies=[]
        cpu=time.process_time()
        start=time.perf_counter()
        for _ in range(25):
            latencies.extend(await asyncio.gather(*(get(i) for i in range(4))))
        elapsed=time.perf_counter()-start
        process=time.process_time()-cpu
        self.assertEqual((len(self.received),self.extra),(50,50))
        events=list(self.routes.activity.events)[:100]
        self.assertEqual(sum('ids' in e for e in events),100)
        await firewall.close()
        result=dict(at=int(time.time()),concurrency=4,requests=len(latencies),origins=[len(self.received),self.extra],
                    host_cpus=os.cpu_count(),elapsed_seconds=round(elapsed,3),parent_cpu_seconds=round(process,3),
                    parent_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    child_peak_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                    median_ms=round(statistics.median(latencies),2),p95_ms=round(sorted(latencies)[94],2),
                    p99_ms=round(sorted(latencies)[98],2),requests_per_second=round(len(latencies)/elapsed,2),
                    scope='Loopback TLS with native inbound CRS, two test origins, shared VM. No customer traffic.')
        Path('docs/gateway-evidence/shared-tls.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    unittest.main(defaultTest='Measurements.measure')
