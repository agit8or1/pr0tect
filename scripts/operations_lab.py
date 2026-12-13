"""Bounded, same-host engineering run. Always uses an ephemeral loopback origin and client."""
import asyncio
import json
import math
import resource
import secrets
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

import test_gateway
from pilot_support import Canary
from pr0tect import reporting
from pr0tect.contracts import Pairing, SCHEMAS
from pr0tect.coverage import fingerprint
from pr0tect.honeypot import Honeypot
from pr0tect.lab import request
from pr0tect.operations import Cases, Notices, drift, timeline
from pr0tect.profile import Invalid
from pr0tect.recovery import Recovery
from pr0tect.store import stamp

CONCURRENT = 4
SAMPLES = 100


def quantiles(samples):
    ordered = sorted(samples)
    return [round(ordered[math.ceil(p*len(samples))-1], 2) for p in (.5, .95, .99)]


class Lab(Canary, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        loop.set_debug(False)
        await self.start_lab()
        self.trust_file = self.ca

    async def test_operations(self):
        await self.activate()
        n = Notices('atlas', 'portal', clock=lambda: self.clock)
        v = Recovery(self.stage, {'lab': secrets.token_bytes(32)}, 'lab', n)
        backup = v.cycle(self.home)
        self.assertIsNone(v.cycle(self.home))
        good = backup.read_bytes()
        with self.assertRaises(Invalid):
            v.restore(good[:-2], self.home/'broken')
        restored = v.restore(good, self.home/'fresh')
        self.assertEqual(restored['mode'], 'inactive')
        baseline = dict(trust=self.trust.current(), certificate=fingerprint(self.gateway.verified_origin[0].hex()),
                        routes=self.inv.show('portal')['profile']['listeners'], policy=self.token['data']['digest'])
        for _ in range(3):
            self.assertEqual(drift(baseline, dict(baseline, policy='other'), n), ['policy'])
        self.assertFalse(drift(baseline, dict(baseline), n))
        notices = []
        n.flush(lambda event: False)
        self.clock += timedelta(seconds=2)
        n.flush(lambda event: notices.append(event) or True)
        self.assertEqual([i['state'] for i in notices], ['alert','recovered']*2)
        pot = Honeypot(self.inv, 'portal', self.gateway.tls)
        self.addAsyncCleanup(pot.stop)
        self.assertIsNone(pot.server)
        self.assertFalse((await pot.start())['reporting'])
        marker = 'NOT-RETAINED'
        async def hit():
            result = await asyncio.to_thread(request, pot.port, self.ca, 'POST', '/decoy/'+marker,
                                             marker.encode(), {'Authorization': marker})
            self.assertEqual((result[0], result[2]), (404, b''))
        with patch('pr0tect.reporting.deliver', side_effect=AssertionError('no outbound delivery')):
            for _ in range(8):
                batch = await asyncio.gather(*(hit() for _ in range(4)), self.call('GET'), self.call())
                self.assertEqual((batch[-2][0], batch[-1][0]), (200,403))
            self.assertEqual(pot.evidence.summary()['count'],32)
            with patch.dict('os.environ', PR0TECT_COMMUNITY_COLLECTOR='https://lab.example/counts'):
                private = reporting.preview(pot.evidence, 'https://private.example/counts')
                community = reporting.preview(pot.evidence, 'https://lab.example/counts', channel='community')
                self.assertNotEqual(private['approval'], community['approval'])
                reporting.cancel(pot.evidence)
                reporting.cancel(pot.evidence,channel='community')
        await pot.stop()
        self.assertIsNone(pot.server)
        self.assertEqual((await self.call('GET'))[0], 200)
        cases = Cases(self.inv, 'portal', clock=lambda:self.clock)
        case = cases.open(pot.evidence, self.deadline(120))
        cases.export(case, self.home/'incident')
        record = cases.verify(json.loads((self.home/'incident').read_bytes()))
        self.assertEqual(len(record['entries']),32)
        self.assertNotIn(marker,json.dumps(record))
        self.stage.rollback(self.token['data']['digest'],'false-positive')
        self.assertEqual(cases.read(case)['status'], 'open')
        timeline(self.stage,self.home/'timeline')
        cases.close(case,'inconclusive')
        self.clock += timedelta(seconds=121)
        self.assertEqual(cases.purge(),None)
        with self.assertRaises(Invalid):
            cases.read(case)
        self.clock += timedelta(days=1)
        restored = v.restore(good,self.home/'old')
        self.assertTrue(restored['stale'] and not restored['listeners'] and not restored['delivery'])
        self.assertTrue(n.active['backup_age'])
        self.assertIsNotNone(v.cycle(self.home))
        pair = Pairing('atlas','portal',clock=lambda:self.clock)
        epoch = pair.pair('atlas','portal', SCHEMAS)
        data = dict(incident=dict(case=case,status='recovered', evidence=fingerprint(record)),
                    health=dict(available=True,checked=stamp(self.clock)),
                    inventory=dict(instance='web-01',component='web',build='lab',
                                   observed=stamp(self.clock),restarted=True),
                    restriction=dict(owner='admin', approved=True, expires=self.deadline(300), reversal='undo'))
        for kind in SCHEMAS:
            msg = dict(id=kind,tenant='atlas',service='portal',generation=epoch,kind=kind,data=data[kind])
            with self.assertRaises(Invalid):
                pair.submit(dict(msg,tenant='other'))
            pair.submit(msg)
            self.assertEqual(pair.receive(kind)['kind'],kind)
            with self.assertRaises(Invalid):
                pair.submit(msg)
        pair.revoke()
        with self.assertRaises(Invalid):
            pair.submit(dict(msg,id='disabled'))
        print('OPERATIONS_RESULTS',json.dumps(dict(decoy=32, gateway=16, notices=len(notices),
            restore_ms=round(1000*v.history[1]['seconds'],2), restored='inactive', contracts=len(data))))

    async def test_capacity(self):
        # No operator-facing option can disable inspection. The baseline is process-local.
        if self.gateway.maintenance:
            self.gateway.maintenance.cancel()
        self.gateway.stage = None
        self.trust = self.trust_file
        real = self.gateway.monitor.inspect
        def off(*args, **kwargs):
            return dict(mode='monitor', matches=[], inspection='skipped', gaps=['baseline'])
        async def one(number, protocol, times):
            kind = 'read' if number%20 < 16 else 'json' if number%20 < 19 else 'upload'
            route, body = {'read':('/preview',b''), 'json':('/publish',b'"'+b'x'*8190+b'"'),
                           'upload':('/upload',b'y'*262144)}[kind]
            method = 'GET' if kind == 'read' else 'POST'
            start = time.perf_counter()
            if protocol == 'h2':
                headers = [(b'content-type',b'application/json')] if body else []
                result = await test_gateway.GatewayTests.h2_call(self, method.encode(),route.encode(),
                                                                  body,headers=headers)
            else:
                result = await self.call(method,route,body,{'Content-Type':'application/json'})
            times[kind].append(1000*(time.perf_counter()-start))
            self.assertEqual(result[0],200)
            self.assertEqual(result[2],body or b'lab response')
        for protocol in ('http/1.1','h2'):
            for trial in range(3):
                for enabled in ((False,True) if trial%2 == 0 else (True,False)):
                    with patch.object(self.gateway.monitor,'inspect', real if enabled else off):
                        times = dict(read=[],json=[],upload=[])
                        await one(0,protocol,times)
                        times['read'].clear()
                        before = self.inv._db.execute('SELECT max(id) FROM events').fetchone()[0]
                        start, cpu = time.perf_counter(), time.process_time()
                        for step in range(0,SAMPLES,CONCURRENT):
                            await asyncio.gather(*(one(step+i,protocol,times) for i in range(CONCURRENT)))
                        dt, used = time.perf_counter()-start, time.process_time()-cpu
                        rows = self.inv._db.execute("SELECT metadata FROM events WHERE kind='request' AND id>?",(before,))
                        decisions = [json.loads(row[0]) for row in rows]
                        self.assertEqual(len(decisions),SAMPLES)
                        if enabled:
                            self.assertFalse(any(d['gaps'] or d['matches'] for d in decisions))
                        print('CAPACITY',json.dumps(dict(protocol=protocol, trial=trial+1, inspection=enabled,
                            requests=SAMPLES, concurrency=CONCURRENT, throughput=round(SAMPLES/dt,1),
                            process_cpu=round(100*used/dt,1),peak_mib=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,1),
                            gaps=sum(bool(d['gaps']) for d in decisions), ms={k:quantiles(v) for k,v in times.items()})),
                            flush=True)


if __name__ == '__main__':
    unittest.main()
