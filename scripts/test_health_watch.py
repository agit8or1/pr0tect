"""Scheduled checks on saved wizard services with real loopback listeners."""
import asyncio
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account
from pr0tect import health_watch as health
from pr0tect.__main__ import arguments, execute
from pr0tect.gateway import Gateway, serve
from pr0tect.lab import rehearsal, request
from pr0tect.onboarding import DemoServices, Wizard
from pr0tect.profile import Invalid


class HealthTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 4
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)/'lab'
        ctx = Account(state).open()
        self.inv = ctx.__enter__()
        self.addCleanup(ctx.__exit__,None,None,None)
        fixture = rehearsal(state,self.inv)
        self.base = await fixture.__aenter__()
        self.addAsyncCleanup(fixture.__aexit__,None,None,None)
        wizard = Wizard(self.inv,self.base.origin.geturl(),self.base.tls.public_root)
        report = await wizard.test(dict(service='billing',hostname='billing.test',
            product='Apache',owner='Web',build='lab',path='/preview'))
        wizard.save(report['ticket'])
        self.gw = Gateway(state,self.inv,'billing',wizard.ca)
        await self.gw.start()
        self.addAsyncCleanup(self.gw.close)
        self.events = []
        self.watch = health.Watch(self.gw,30,emit=self.events.append)

    async def test_real_traffic_is_recorded_separately(self):
        result, reply = await asyncio.gather(self.watch.check(),asyncio.to_thread(
            request,self.gw.port,self.gw.tls.public_root,'GET','/preview',host='billing.test'))
        self.assertEqual((result['state'],reply[0]),('healthy',200))
        self.assertFalse(self.gw.health_peers)
        events = self.inv.events('billing')['events']
        self.assertEqual(sum(e['kind']=='request' for e in events),1)
        self.assertEqual(execute(arguments(['health-status','billing']),self.inv),result)

    async def test_transitions_and_recovery(self):
        with patch.object(health,'probe',side_effect=['origin_unavailable']*3+['ok','ok']):
            for state in ('failing','down','down','healthy','healthy'):
                self.assertEqual((await self.watch.check())['state'],state)
        self.assertEqual([e['event'] for e in self.events],['failing','down','recovered'])
        self.assertTrue(self.gw.server.is_serving())
        self.assertEqual(self.watch.snapshot()['failures'],0)

    async def test_deadline_and_certificate_change(self):
        with patch.object(health,'probe',side_effect=asyncio.TimeoutError):
            self.assertEqual((await self.watch.check())['reason'],'timeout')
        proof = dict(self.watch.proof,fingerprint='a'*64)
        self.assertEqual(await health.probe(self.gw,proof),'certificate_changed')

    async def test_pause_and_drift_skip_network(self):
        with patch.object(health,'probe') as probe:
            with patch.object(self.gw.traffic,'holds',{'hold':True}):
                self.assertEqual((await self.watch.check())['state'],'paused')
            self.watch.proof['path'] = '/changed'
            self.assertEqual((await self.watch.check())['reason'],'configuration_changed')
            probe.assert_not_called()

    async def test_history_limits_and_integrity(self):
        for _ in range(55):
            self.watch._store('timeout',1)
            self.watch._store('ok',1)
        self.assertEqual(len(health.latest(self.inv,'billing')['history']),12)
        db = self.inv._db
        count = db.execute("SELECT count(*) FROM events WHERE kind='health_transition'").fetchone()[0]
        self.assertEqual(count,100)
        with db:
            db.execute("UPDATE service_health SET body='{}'")
        with self.assertRaises(Invalid):
            health.latest(self.inv,'billing')

    async def test_schedule_and_stop(self):
        self.addAsyncCleanup(self.watch.close)
        await self.watch.start()
        with self.assertRaises(Invalid):
            await self.watch.start()
        future = health.utcnow()+timedelta(minutes=2)
        with patch.object(health,'utcnow',return_value=future):
            self.assertEqual(self.watch.snapshot()['state'],'stale')
        await self.watch.close()
        self.assertEqual(health.latest(self.inv,'billing')['state'],'stopped')
        self.assertTrue(self.gw.server.is_serving())

    async def test_scope(self):
        for value in (0,True,29,3601,'30'):
            with self.assertRaises(Invalid):
                health.interval_seconds(value)
        with self.assertRaises(Invalid):
            health.Watch(self.base,30)
        with self.assertRaises(Invalid):
            await serve(None,self.inv,'billing',None,0,workers=2,health_interval=30)
        with self.inv._db:
            self.inv._db.execute('UPDATE operators SET enabled=0')
        with patch.object(health,'probe') as probe:
            with self.assertRaises(Invalid):
                await self.watch.check()
            probe.assert_not_called()

    async def test_demo_schedule(self):
        demo = DemoServices(self.base)
        demo.records['billing'] = dict(service='billing')
        demo.active['billing'] = self.gw
        self.addAsyncCleanup(demo.stop_watch,'billing')
        key = dict(service='billing')
        with self.assertRaises(Invalid):
            await demo.action('check',key)
        with self.assertRaises(Invalid):
            await demo.action('schedule',dict(key,seconds=31))
        await demo.action('schedule',dict(key,seconds=60))
        await demo.action('check',key)
        saved = await demo.action('status',{})
        self.assertEqual(saved['services'][0]['health']['state'],'healthy')
        await demo.action('schedule',dict(key,seconds=0))
        self.assertFalse(demo.watches)
        self.assertTrue(self.gw.server.is_serving())
