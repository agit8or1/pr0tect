"""Optional 40-process correctness exercise for the loopback HTTP/2 gateway."""
import asyncio
import json
import sys
import unittest

from capacity_lab import Client
import gateway_lab
import test_custom
import test_traffic
from pr0tect.pool import Pool

WORKERS = 40


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux worker pool')
class SharedContract(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = gateway_lab.GatewayAcceptance.asyncSetUp
    tls = gateway_lab.GatewayAcceptance.tls
    committed = gateway_lab.GatewayAcceptance.committed

    async def test_pause_and_resume(self):
        doc = test_custom.policy(test_custom.RULE)['policy']
        self.inv.save_policy(json.dumps(doc).encode(), 1, 'Review JSON contract')
        pool = self.pool = Pool(self.state, self.inv, 'portal', self.ca, WORKERS,
                                event_wal=True, session_requests=12)
        self.addAsyncCleanup(pool.close)
        self.assertEqual((await pool.start())['ready'], WORKERS)
        clients = [Client(*(await self.tls('h2')), 'h2') for _ in range(WORKERS)]
        self.assertTrue(all(slot.active == 1 for slot in pool.slots))
        ctrl = pool.gateway.traffic
        count = 0

        async def batch(payload, status, group=None):
            nonlocal count
            selected = clients if group is None else group
            replies = await asyncio.gather(*(client._h2(b'POST', b'/publish', payload)
                                             for client in selected))
            for code, body in replies:
                self.assertEqual(code, status)
                self.assertEqual(body, payload if status == 200 else b'')
            count += len(selected)
            return await self.committed(count)

        async def reconnect(positions):
            # A refused exchange closes the gateway session. Wait for the slots to return
            # before re-establishing exactly one connection on each worker.
            for i in positions:
                clients[i].writer.close()
            for _ in range(250):
                if sum(slot.active for slot in pool.slots) == WORKERS - len(positions):
                    break
                await asyncio.sleep(.02)
            else:
                self.fail('Refused sessions did not release their slots')
            for i in positions:
                clients[i] = Client(*(await self.tls('h2')), 'h2')
            self.assertTrue(all(slot.active == 1 for slot in pool.slots))

        valid = b'{"state":"ready"}'
        first = await batch(b'{}', 200)
        self.assertEqual(first['matches'], [test_custom.KEY])
        opts = test_traffic.proposal(ctrl, finding=first['finding'],
                                     choice='signature-'+test_custom.KEY, armed=True)
        test_traffic.commit(ctrl, opts)
        await batch(b'{}', 200, clients[:2])
        await batch(valid, 200)
        self.assertEqual(ctrl.counts()['armed'], 1)
        await batch(b'{}', 503, clients[2:3])
        self.assertEqual(ctrl.counts()['paused'], 1)
        await reconnect([2])
        # Lose a worker with a live client while the signature pause is active.
        victim = pool.slots[0]
        victim.process.kill()
        for _ in range(500):
            lost = [i for i, c in enumerate(clients) if c.reader.at_eof() or c.writer.is_closing()]
            if victim.generation == 2 and victim.ready and len(lost) == 1:
                break
            await asyncio.sleep(.02)
        else:
            self.fail('Replacement or interrupted client was not observed')
        await reconnect(lost)
        previous = victim.committed
        await batch(b'{"state":false}', 503)
        self.assertEqual(victim.committed, previous + 1)
        await reconnect(range(WORKERS))
        await batch(valid, 200)
        state = ctrl.state()
        test_traffic.commit(ctrl, dict(version=state['version'], resume=state['holds'][0]['id']))
        await batch(b'{}', 200)
        stats = pool.status()
        self.assertEqual(stats['ready'], WORKERS)
        self.assertEqual(stats['findings'], 3*WORKERS+3)
        self.assertEqual([slot.generation for slot in pool.slots], [2] + [1]*(WORKERS-1))
        self.assertTrue(all(slot.committed >= 5 for slot in pool.slots))
        self.assertEqual(stats['recoveries'], 1)
        self.assertEqual(stats['interrupted'], 1)
        for metric in ('rejected', 'gaps', 'write_errors'):
            self.assertEqual(stats[metric], 0, metric)
        print(f'{WORKERS} workers, {count} HTTP/2 requests, {WORKERS+1} paused, replacement enforced pause and resume, valid traffic preserved')


if __name__ == '__main__':
    unittest.main()
