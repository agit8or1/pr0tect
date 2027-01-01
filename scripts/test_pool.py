"""Multiprocess loopback integration tests. All names, keys and clients are disposable."""
import asyncio
import json
import ssl
import sys
import unittest
from unittest.mock import patch

from capacity_lab import CASES, Client, origin
from lab_support import save
from pilot_support import Pilot
from pr0tect.certificates import LabTLS
from pr0tect.lab import HOST, ORIGIN, profile
from pr0tect.pool import Pool, worker_count
from pr0tect.profile import Invalid


class Sizing(unittest.TestCase):
    def test_worker_bounds(self):
        for cpu, ram, expected in [(2,4,1), (40,128,10), (96,128,16), (1024,4096,128)]:
            with patch('pr0tect.sizing.hardware', return_value=dict(cpu=cpu,ram=ram)):
                self.assertEqual(worker_count('auto'),expected)
        for number in (0,-1,'0','129',True,2.2,'six'):
            with self.assertRaises(Invalid):
                worker_count(number)
        self.assertEqual(worker_count('40'),40)


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux descriptor passing')
class PoolTests(Pilot, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        save(self.inv, profile(ORIGIN, 8443))
        tls = LabTLS(self.state, self.inv, 'origin')
        tls.refresh()
        self.ca = tls.public_root
        self.upstream_protocols = []
        self.origin_handler = origin

        async def observed_origin(reader, writer):
            self.upstream_protocols.append(writer.get_extra_info('ssl_object').selected_alpn_protocol())
            await self.origin_handler(reader, writer)

        self.backend = await asyncio.start_server(observed_origin, '127.0.0.1', 0, ssl=tls.context)
        self.addCleanup(self.backend.close)
        self.prepare(self.backend.sockets[0].getsockname()[1])

    async def start(self, **kw):
        self.pool = Pool(self.state, self.inv, 'portal', self.ca, 2, session_requests=8, **kw)
        self.addAsyncCleanup(self.pool.close)
        return await self.pool.start()

    async def connect(self, proto='http/1.1'):
        ctx = ssl.create_default_context(cafile=self.ca)
        ctx.set_alpn_protocols([proto])
        c = await Client.connect(self.pool.port, ctx, proto)
        self.addCleanup(c.writer.close)
        return c

    async def wait(self, condition):
        for _ in range(500):
            if condition():
                return
            await asyncio.sleep(.02)
        self.fail(str(self.pool.status()))

    def records(self):
        return [e['metadata'] for e in self.inv.events('portal')['events'] if e['kind']=='request']

    async def test_dispatch(self):
        status = await self.start(connections=2,event_wal=True)
        self.assertEqual(status['connection_limit'], 4)
        self.assertEqual(status['journal'], 'wal')
        clients = [await self.connect(proto) for proto in ('http/1.1','h2')*2]
        for case in ('read','json','upload'):
            await asyncio.gather(*(c.request(case) for c in clients))
        await self.wait(lambda: len(self.records())==12)
        self.assertEqual([s.active for s in self.pool.slots],[2,2])
        self.assertEqual(self.upstream_protocols, ['http/1.1'] * 4)
        self.assertEqual({e['worker'] for e in self.records()},{1,2})
        self.assertEqual({e['protocol'] for e in self.records()},{'http/1.1','h2'})
        self.assertTrue(all(e['status']==200 and not e['lost_events'] for e in self.records()))

    async def test_exit_preserves_service_and_policy(self):
        await self.start()
        failed = await self.connect()
        survivor = await self.connect('h2')
        await failed.request('read')
        await survivor.request('json')
        await self.wait(lambda: sum(s.committed for s in self.pool.slots)==2)
        first, second = self.pool.slots
        self.assertNotEqual(first.process.pid,second.process.pid)
        policy = self.inv.show('portal',policy=True)['policy']
        policy['routes'][1]['methods'] = ['POST']
        self.inv.save_policy(json.dumps(policy).encode(),1,'Pending restart')
        first.process.kill()
        await survivor.request('read')
        await self.wait(lambda: first.generation==2 and first.ready)
        recovered = await self.connect()
        await recovered.request('read')
        await self.wait(lambda: len(self.records())==4)
        self.assertEqual(first.interrupted,1)
        self.assertEqual(second.generation,1)
        self.assertEqual({e['policy_revision'] for e in self.records()},{1})
        self.assertFalse(any(e['matches'] for e in self.records()))
        self.assertEqual({e['generation'] for e in self.records()},{1,2})
        events = [e for e in self.inv.events('portal')['events'] if e['kind']=='worker_exit']
        self.assertTrue(events[0]['metadata']['audit_gap_possible'])

    async def test_worker_loss_before_response_does_not_replay_post(self):
        # An exact synthetic POST reaches the origin once, but its worker
        # disappears before the origin can return a response.
        arrived, release = asyncio.Event(), asyncio.Event()
        seen = []

        async def held_origin(reader, writer):
            try:
                while True:
                    headers = await reader.readuntil(b'\r\n\r\n')
                    method, path, _ = headers.split(b'\r\n', 1)[0].split()
                    length = next((int(line.split(b':', 1)[1])
                                   for line in headers.split(b'\r\n')
                                   if line.lower().startswith(b'content-length:')), 0)
                    if not 0 <= length <= 8192:
                        return
                    body = await reader.readexactly(length)
                    if (method, path, body) not in CASES.values():
                        return
                    seen.append((method, path))
                    if (method, path) == CASES['json'][:2]:
                        arrived.set()
                        await release.wait()
                    response = body or b'lab response'
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: ' +
                                 str(len(response)).encode() + b'\r\n\r\n' + response)
                    await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()

        self.origin_handler = held_origin
        await self.start(connections=1, event_wal=True)
        failed, survivor = await self.connect(), await self.connect('h2')
        first, second = self.pool.slots
        pending = asyncio.create_task(failed.request('json'))
        try:
            await asyncio.wait_for(arrived.wait(), 5)
            self.assertEqual(seen, [CASES['json'][:2]])
            self.assertEqual(self.pool.status()['pending_audits'], 0)
            first.process.kill()
            with self.assertRaises((asyncio.IncompleteReadError, OSError, RuntimeError)):
                await asyncio.wait_for(pending, 5)
            release.set()
            await asyncio.wait_for(survivor.request('read'), 5)
            await self.wait(lambda: first.generation == 2 and first.ready)
            replacement = await self.connect()
            await asyncio.wait_for(replacement.request('read'), 5)
            await self.wait(lambda: sum(s.committed for s in self.pool.slots) == 2)
            self.assertEqual(seen.count(CASES['json'][:2]), 1)
            self.assertEqual(seen.count(CASES['read'][:2]), 2)
            self.assertEqual(second.generation, 1)
            self.assertEqual(first.interrupted, 1)
            self.assertEqual(self.pool.status()['pending_audits'], 0)
            self.assertEqual({e['method'] for e in self.records()}, {'GET'})
            self.assertTrue(all(e['status'] == 200 and e['lost_events'] == 0
                                for e in self.records()))
            events = self.inv.events('portal', workers_only=True)['events']
            self.assertEqual([e['kind'] for e in events], ['worker_recovered','worker_exit'])
            self.assertTrue(events[1]['metadata']['audit_gap_possible'])
        finally:
            release.set()
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)

    async def test_worker_loss_after_response_settles_received_audit(self):
        await self.start(connections=1, event_wal=True)
        failed, survivor = await self.connect('h2'), await self.connect()
        first, second = self.pool.slots
        arrived, release = asyncio.Event(), asyncio.Event()
        commit = self.pool.gateway.record_request

        async def delayed(metadata):
            if metadata['worker'] == 1 and metadata['generation'] == 1:
                arrived.set()
                await release.wait()
            return await commit(metadata)

        with patch.object(self.pool.gateway, 'record_request', side_effect=delayed):
            try:
                # A valid reply precedes the deliberately held audit commit.
                await asyncio.wait_for(failed.request('json'), 5)
                await asyncio.wait_for(arrived.wait(), 5)
                self.assertEqual(first.committed, 0)
                snapshot = self.pool.status()
                self.assertEqual(snapshot['pending_audits'], 1)
                self.assertEqual(snapshot['slots'][0]['pending_audits'], 1)
                first.process.kill()
                await self.wait(lambda: first.channel is None)
                self.assertFalse(first.ready)
                self.assertEqual(first.generation, 1)
                self.assertEqual(self.pool.status()['pending_audits'], 1)
                # Another worker remains useful while the held record settles.
                await asyncio.wait_for(survivor.request('read'), 5)
                await self.wait(lambda: second.committed == 1)
                self.assertEqual(first.committed, 0)
                release.set()
                await self.wait(lambda: first.ready and first.generation == 2)
                self.assertEqual(first.committed, 1)
                self.assertEqual(self.pool.status()['pending_audits'], 0)
                replacement = await self.connect('h2')
                await asyncio.wait_for(replacement.request('read'), 5)
                await self.wait(lambda: sum(s.committed for s in self.pool.slots) == 3)
                records = self.records()
                self.assertEqual(len(records), 3)
                saved = [e for e in records if e['method'] == 'POST']
                self.assertEqual(len(saved), 1)
                self.assertEqual((saved[0]['worker'], saved[0]['generation'], saved[0]['status']),
                                 (1, 1, 200))
                events = self.inv.events('portal', workers_only=True)['events']
                self.assertTrue(events[1]['metadata']['audit_gap_possible'])
                self.assertEqual(self.pool.status()['write_errors'], 0)
            finally:
                release.set()

    async def test_worker_history_survives_a_busy_service(self):
        from pr0tect.__main__ import arguments, execute
        info = await self.start()
        failed = self.pool.slots[0]
        await self.connect()
        failed.process.kill()
        await self.wait(lambda: failed.ready and failed.generation == 2)
        self.pool.refresh_identity(rotate=True)
        await self.pool.ready(5)
        with self.inv._write():
            self.inv._event('other', 'worker_exit', {})
            for _ in range(120):
                self.inv._event('portal', 'request', {})
        all_events = execute(arguments(['events', 'portal']), self.inv)['events']
        self.assertEqual(len(all_events), 100)
        self.assertEqual({e['kind'] for e in all_events}, {'request'})
        events = execute(arguments(['events', 'portal', '--workers-only']), self.inv)['events']
        self.assertEqual([e['kind'] for e in events], ['worker_recovered','worker_exit'])
        for event in events:
            self.assertEqual(event['metadata']['pool_id'], info['pool_id'])
            self.assertEqual(event['metadata']['worker'], 1)
            self.assertEqual(event['metadata']['policy_revision'], info['policy_revision'])
        self.assertEqual(events[0]['metadata']['generation'], 2)
        self.assertEqual(events[0]['metadata']['recovery_ms'], failed.last_recovery_ms)
        self.assertGreaterEqual(failed.last_recovery_ms, 100)
        self.assertEqual(self.pool.status()['recoveries'], 1)
        self.assertEqual(self.pool.status()['interrupted'], 1)
        with self.assertRaises(Invalid):
            self.inv.events('portal', workers_only='yes')

    async def test_budget_is_global_across_workers_and_restart(self):
        policy = self.inv.show('portal',policy=True)['policy']
        policy['rate'] = policy['routes'][1]['rate'] = {'burst':1,'per_minute':1}
        self.inv.save_policy(json.dumps(policy).encode(),1,'Shared budgets')
        await self.start()
        for protocol in ('h2','http/1.1'):
            c = await self.connect(protocol)
            await c.request('read')
        await self.wait(lambda: len(self.records())==2)
        self.assertEqual(sorted(len(e['matches']) for e in self.records()),[0,2])
        first = self.pool.slots[0]
        first.process.kill()
        await self.wait(lambda: first.ready and first.generation==2)
        third = await self.connect()
        await third.request('read')
        await self.wait(lambda: len(self.records())==3)
        self.assertEqual(set(self.records()[0]['matches']),{'RATE-001','RATE-002'})

    async def test_cert_rotation_and_credit_return(self):
        import hashlib
        started = await self.start(connections=1)
        first, second = await self.connect(), await self.connect('h2')
        await first.request('read')
        await second.request('json')
        with self.assertRaises((OSError,asyncio.IncompleteReadError)):
            await asyncio.wait_for(self.connect(),3)
        self.assertEqual(self.pool.rejected,1)
        status = self.pool.refresh_identity(rotate=True)
        await self.pool.ready(5)
        self.assertNotEqual(status['sha256'],started['sha256'])
        await second.request('json')
        for c in (first,second):
            c.writer.close()
        await self.wait(lambda: not any(s.active for s in self.pool.slots))
        for proto in ('h2','http/1.1'):
            c = await self.connect(proto)
            cert = c.writer.get_extra_info('ssl_object').getpeercert(binary_form=True)
            self.assertEqual(hashlib.sha256(cert).hexdigest(), status['sha256'])
            await c.request('read')
        await self.wait(lambda: len(self.records())==5)

    async def test_forced_drain_records_interrupted_sessions(self):
        await self.start()
        client = await self.connect()
        await client.request('read')
        await self.wait(lambda: self.pool.slots[0].committed == 1)
        with patch('pr0tect.pool.DRAIN_SECONDS', .08):
            await asyncio.wait_for(self.pool.close(), 5)
        self.assertEqual([s.interrupted for s in self.pool.slots], [1, 0])
        self.assertTrue(all(s.channel is None and not s.active for s in self.pool.slots))
        exits = [e['metadata'] for e in self.inv.events('portal')['events'] if e['kind']=='worker_exit']
        self.assertEqual(len(exits), 1)
        self.assertEqual(self.pool.status()['recoveries'], 0)
        self.assertEqual(exits[0]['interrupted'], 1)
        self.assertTrue(exits[0]['audit_gap_possible'])

    async def test_handshake_failure_returns_credit(self):
        await self.start(connections=1)
        ctx = ssl.create_default_context(cafile=self.ca)
        with self.assertRaises(OSError):
            await asyncio.wait_for(asyncio.open_connection(
                '127.0.0.1', self.pool.port, ssl=ctx, server_hostname='unknown.test'), 5)
        await self.wait(lambda: not any(s.active for s in self.pool.slots))
        clients = [await self.connect() for _ in range(2)]
        await asyncio.gather(*(c.request('read') for c in clients))
        await self.wait(lambda: len(self.records()) == 2)
        self.assertTrue(all(s.generation == 1 for s in self.pool.slots))

    async def test_repeated_failure_stops_pool_and_reaps_children(self):
        with patch('pr0tect.pool.RESTART_LIMIT',0):
            await self.start()
            self.pool.slots[0].process.kill()
            await asyncio.wait_for(self.pool.failed.wait(), 5)
            await self.pool.close()
            self.assertTrue(all(not s.ready and s.channel is None for s in self.pool.slots))
            with self.assertRaises(OSError):
                await self.connect()

    async def test_audit_failure_is_counted_once_and_recovers(self):
        import sqlite3
        info = await self.start()
        self.assertEqual(info['journal'],'delete')
        c = await self.connect()
        with patch.object(self.pool.gateway.journal,'_commit',side_effect=sqlite3.OperationalError('full')):
            await c.request('read')
            await self.wait(lambda: self.pool.write_errors==1)
        await c.request('json')
        await self.wait(lambda: len(self.records())==1)
        self.assertEqual(self.records()[0]['lost_events'],1)
        self.assertEqual(self.pool.status()['write_errors'],1)
