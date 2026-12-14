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

    async def test_network_report(self):
        import json
        from export_probe import export
        from test_network_report import fixture
        now = health.utcnow().replace(microsecond=0)
        root = self.gw.directory
        fixture(root/'network',now.timestamp())
        export(root/'network',root/'samples','atlas','billing','branch',4)
        for offset,reason in [(90,'ok'),(60,'timeout'),(30,'timeout'),(0,'ok')]:
            with patch.object(health,'utcnow',return_value=now-timedelta(seconds=offset)):
                self.watch._store(reason,5)
        command = arguments(['m0nitor-report','billing','branch','4',str(root/'samples')])
        result = execute(command,self.inv)
        self.assertEqual([(x['gateway'],x['network']) for x in result['transitions']],
                         [('recovered','responding'),('down','partial-loss'),
                          ('failing','unreachable'),('healthy','responding')])
        self.assertNotIn('sensitive',json.dumps(result))
        data = json.loads((root/'samples').read_bytes())
        data['samples'] = data['samples'][:1]
        (root/'samples').write_text(json.dumps(data))
        self.assertEqual(execute(command,self.inv)['transitions'][0]['network'],'unknown')
        command.site='other'
        with self.assertRaises(Invalid):
            execute(command,self.inv)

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

    async def test_observed_recovery_and_samples(self):
        start = health.utcnow()
        for seconds,reason in [(0,'ok'),(30,'timeout'),(60,'origin_unavailable'),(90,'ok')]:
            with patch.object(health,'utcnow',return_value=start+timedelta(seconds=seconds)):
                self.watch._store(reason,10)
                result = self.watch.snapshot()
                if seconds == 60:
                    self.assertTrue(result['attention'])
                    self.assertIn('listener',result['guidance'])
                    self.assertEqual(result['failure_since'],health.stamp(start+timedelta(seconds=30)))
        self.assertEqual(result['recent'],dict(passed=2,total=4))
        self.assertEqual(result['last_recovery_seconds'],60)
        self.assertIsNone(result['failure_since'])
        self.assertFalse(result['attention'])
        self.assertEqual(self.events[-1]['seconds'],60)

    async def test_window_and_interrupted_observation(self):
        for _ in range(31):
            self.watch._store('ok',1)
        for reason in ['timeout','paused','configuration_changed','stopped','ok']:
            self.watch._store(reason,1)
        result = self.watch.snapshot()
        self.assertEqual(result['recent'],dict(passed=29,total=30))
        self.assertIsNone(result['last_recovery_seconds'])

    async def test_certificate_window_and_old_summary(self):
        self.watch._store('ok',5)
        now = health.utcnow()
        with patch.object(health,'utcnow',return_value=now):
            for days,label in [(15,'current'),(14,'renew_soon'),(0,'expired')]:
                record = dict(self.watch.record,expires=health.stamp(now+timedelta(days=days)))
                result = health.view(record)
                self.assertEqual(result['certificate'],label)
                self.assertEqual(result['attention'],days<=14)
                self.assertEqual(result['state'],'healthy')
        for key in ('expires','failure_since','samples','last_recovery_seconds'):
            del record[key]
        self.assertEqual(health.view(record)['recent']['total'],0)
        self.assertNotIn('certificate',health.view(record))

    async def test_report_is_read_only_and_scoped(self):
        self.watch._store('origin_unavailable',12)
        with patch.object(health,'probe') as probe:
            report = execute(arguments(['health-report']),self.inv)
            probe.assert_not_called()
        self.assertEqual(report['attention'],1)
        self.assertGreaterEqual(report['total'],2)
        first = report['services'][0]
        self.assertEqual(first['service'],'billing')
        self.assertTrue(first['attention'])
        self.assertFalse(set(first)&{'history','hostname','upstream','path','fingerprint','samples'})
        self.assertEqual(report['services'][1]['state'],'unchecked')
        with self.inv._db:
            self.inv._db.execute("UPDATE service_health SET body='{}'")
        with self.assertRaises(Invalid):
            health.report(self.inv)
        with self.inv._db:
            self.inv._db.execute('UPDATE operators SET enabled=0')
        with self.assertRaises(Invalid):
            health.report(self.inv)

    async def test_stale_gap_cannot_confirm_outage_or_recovery(self):
        self.watch._store('timeout',10)
        later = health.utcnow()+timedelta(hours=1)
        with patch.object(health,'utcnow',return_value=later):
            self.watch._store('timeout',10)
            self.assertEqual(self.watch.snapshot()['failures'],1)
            self.assertEqual(self.watch.snapshot()['failure_since'],health.stamp(later))
        with patch.object(health,'utcnow',return_value=later+timedelta(hours=1)):
            self.watch._store('ok',1)
            self.assertEqual(self.events[-1]['event'],'healthy')
            self.assertIsNone(self.watch.snapshot()['last_recovery_seconds'])

    async def test_schedule_failure_preserves_listener(self):
        demo = DemoServices(self.base)
        demo.records['billing'] = dict(service='billing')
        demo.active['billing'] = self.gw
        with patch('pr0tect.onboarding.Watch',side_effect=Invalid('unavailable')):
            result = await demo.action('schedule',dict(service='billing',seconds=60))
        self.assertIn('schedule_error',result['services'][0])
        self.assertTrue(self.gw.server.is_serving())
        self.assertFalse(demo.watches)

    async def test_maintenance_timing_and_resume(self):
        change = health.maintenance.change
        start = health.utcnow().replace(microsecond=0)+timedelta(hours=1)
        change(self.inv,'billing',10,health.stamp(start))
        with patch.object(health,'probe',return_value='timeout') as probe:
            for minutes,state in [(-1,'failing'),(0,'maintenance'),(9,'maintenance'),(10,'failing'),(11,'down')]:
                with patch.object(health.maintenance,'utcnow',return_value=start+timedelta(minutes=minutes)), \
                        patch.object(health,'utcnow',return_value=start+timedelta(minutes=minutes)):
                    result = await self.watch.check()
                    self.assertEqual(result['state'],state)
                    if state=='maintenance':
                        self.assertEqual(result['recent']['total'],1)
                        self.assertFalse(result['attention'])
                        self.assertTrue(result['window']['active'])
            self.assertEqual(probe.await_count,3)
        self.assertTrue(self.gw.server.is_serving())
        self.assertNotIn('window',result)

    async def test_maintenance_cli_and_scope(self):
        def cli(*args):
            return execute(arguments(['health-maintenance','billing',*args]),self.inv)
        for minutes in ('-1','0','1441'):
            with self.assertRaises(Invalid):
                cli('--minutes',minutes)
        for delta in (-1,31):
            with self.assertRaises(Invalid):
                cli('--minutes','60','--start',health.stamp(health.utcnow()+timedelta(days=delta)))
        self.assertTrue(cli('--minutes','1')['window']['active'])
        with self.assertRaises(Invalid):
            cli('--minutes','2')
        await self.watch.check()
        report = health.report(self.inv)
        self.assertEqual([r['service'] for r in report['services'] if 'window' in r],['billing'])
        self.assertEqual(health.Watch(self.gw,30).snapshot()['state'],'maintenance')
        self.assertIsNone(cli('--cancel')['window'])
        audit = [r['metadata'] for r in self.inv.events('billing')['events'] if r['kind']=='health_window']
        self.assertEqual([r['action'] for r in audit],['cancelled','scheduled'])
        self.assertEqual(audit[0]['operator'],self.inv.user)
        with self.inv._db:
            self.inv._db.execute('UPDATE operators SET enabled=0')
        with self.assertRaises(Invalid):
            cli('--minutes','5')

    async def test_damaged_window_cannot_suppress_checks(self):
        health.maintenance.change(self.inv,'billing',15)
        with self.inv._db:
            self.inv._db.execute("UPDATE health_windows SET body='{}'")
        result = await self.watch.check()
        self.assertEqual(result['state'],'healthy')
        self.assertTrue(result['attention'])
        self.assertTrue(result['window']['invalid'])
        health.maintenance.change(self.inv,'billing',0)
        self.assertFalse(self.watch.snapshot()['attention'])

    async def test_maintenance_during_probe(self):
        async def interrupted(*args):
            health.maintenance.change(self.inv,'billing',15)
            return 'timeout'
        with patch.object(health,'probe',side_effect=interrupted):
            result = await self.watch.check()
        self.assertEqual(result['state'],'maintenance')
        self.assertEqual(result['recent']['total'],0)
        self.assertFalse(result['attention'])

    async def test_demo_maintenance_lifecycle(self):
        demo = DemoServices(self.base)
        demo.records['billing'] = dict(service='billing')
        demo.active['billing'] = self.gw
        self.addAsyncCleanup(demo.stop_watch,'billing')
        key = dict(service='billing')
        plan = dict(key,minutes=30)
        with self.assertRaises(Invalid):
            await demo.action('maintenance',plan)
        await demo.action('schedule',dict(key,seconds=30))
        for bad in (False,1.5,'0',None):
            with self.assertRaises(Invalid):
                await demo.action('maintenance',dict(key,minutes=bad))
        with patch.object(health,'probe') as probe:
            await demo.action('maintenance',plan)
            await demo.action('check',key)
            with self.assertRaises(Invalid):
                await demo.action('retest',key)
            result = await demo.action('schedule',dict(key,seconds=60))
            self.assertEqual(result['services'][0]['health']['state'],'maintenance')
            probe.assert_not_called()
        result = await demo.action('maintenance',dict(key,minutes=0))
        self.assertEqual(result['services'][0]['health']['state'],'healthy')
        await demo.action('maintenance',plan)
        await demo.action('schedule',dict(key,seconds=0))
        self.assertIsNone(health.maintenance.current(self.inv,'billing'))
