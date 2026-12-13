import asyncio
import json
import secrets
import sqlite3
import unittest
from datetime import timedelta
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilot_support import Canary
from pr0tect.contracts import Pairing, SCHEMAS
from pr0tect.coverage import fingerprint
from pr0tect.honeypot import Honeypot
from pr0tect.lab import request
from pr0tect.operations import Cases, Notices, drift, timeline
from pr0tect.profile import Invalid
from pr0tect.publisher import public, delegate
from pr0tect.recovery import Recovery
from pr0tect.store import stamp
from pr0tect.validation import evaluate


class Operations(Canary, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        await self.start_lab()
        self.notices = Notices('atlas', 'portal', clock=lambda: self.clock)

    async def test_upload_budget_is_literal_and_bounded(self):
        policy = self.inv.show('portal', policy=True)['policy']
        for invalid in (True, 0, -1, 262145):
            policy['routes'][-1]['inspection_bytes'] = invalid
            with self.assertRaises(Invalid):
                self.inv.save_policy(json.dumps(policy).encode(), 1, 'Bad budget')
        for path, size, encoding, gap in [('/upload',262144,'identity',[]),
                                         ('/upload',262145,'identity',['inspection_budget']),
                                         ('/upload',65537,'gzip',['inspection_budget']),
                                         ('/login',65537,'identity',['inspection_budget'])]:
            self.assertEqual((await self.call('POST', path, b'x'*size, {'Content-Encoding': encoding}))[0],200)
            self.assertEqual(self.inv.events('portal')['events'][0]['metadata']['gaps'], gap)

    async def test_backup_verify_revoke_rotate_and_expire(self):
        await self.activate()
        keys = {'one': secrets.token_bytes(32), 'two': secrets.token_bytes(32)}
        vault = Recovery(self.stage, keys, 'one', self.notices)
        path = vault.cycle(self.home)
        self.assertIsNone(vault.cycle(self.home))
        data = path.read_bytes()
        self.assertNotIn(b'portal.atlas.example', data)
        bad = json.loads(data)
        bad['sealed'] = bytes([int(bad['sealed'][:2],16)^1]).hex()+bad['sealed'][2:]
        with self.assertRaises(Invalid):
            vault.restore(json.dumps(bad).encode(), self.home/'corrupt')
        self.assertFalse((self.home/'corrupt').exists())
        self.assertTrue(self.notices.active['restore'])
        restored = vault.restore(data, self.home/'readonly')
        self.assertEqual(restored['mode'], 'inactive')
        self.assertFalse(restored['stale'] or restored['listeners'] or restored['delivery'])
        self.assertIsNone(self.notices.active['restore'])
        key = public(Ed25519PrivateKey.generate())
        self.trust.recover(delegate(self.root, 2, key, [public(self.publisher)]))
        restored = vault.restore(data, self.home/'fresh')
        self.assertTrue(restored['stale'])
        self.assertEqual(restored['trust']['issuer'], key)
        self.assertIsNotNone(vault.cycle(self.home))
        self.clock += timedelta(days=1, seconds=1)
        vault.restore(data, self.home/'old')
        self.assertTrue(self.notices.active['backup_age'])
        vault.active = 'two'
        with self.assertRaises(Invalid):
            vault.restore(data, self.home/'retired')
        self.assertIsNotNone(vault.cycle(self.home))
        self.assertTrue(vault.success)
        self.assertLess(vault.history[-1]['seconds'], 1800)

    async def test_timeline_and_case_hold_isolation(self):
        await self.activate()
        self.stage.rollback(self.token['data']['digest'], 'false-positive')
        path = self.home/'timeline.json'
        signature = timeline(self.stage, path)
        data = json.loads(path.read_bytes())['data']
        self.assertEqual(signature, fingerprint(data))
        self.assertEqual(data['decisions'][-1]['action'], 'rollback')
        self.assertEqual(data['unverified'], 1)
        self.assertIn(self.report['id'], data['assessments'])
        pot = Honeypot(self.inv, 'portal', self.gateway.tls)
        self.assertIsNone(pot.server)
        await pot.start()
        self.addAsyncCleanup(pot.stop)
        marker = 'DO-NOT-RETAIN'
        await asyncio.to_thread(request, pot.port, self.ca, 'POST', '/private/'+marker,
                                marker.encode(), {'Authorization': marker})
        cases = Cases(self.inv, 'portal', clock=lambda: self.clock)
        key = cases.open(pot.evidence, self.deadline(90))
        out = self.home/'case.json'
        cases.export(key, out)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(marker, out.read_text())
        saved = json.loads(out.read_bytes())
        self.assertEqual(cases.verify(saved)['status'], 'open')
        saved['data']['owner'] = 'other'
        with self.assertRaises(Invalid):
            cases.verify(saved)
        cases.close(key, 'inconclusive')
        self.assertEqual(cases.read(key)['status'], 'inconclusive')
        self.clock += timedelta(seconds=91)
        with self.assertRaises(Invalid):
            cases.read(key)
        self.assertFalse(self.inv._db.execute('SELECT 1 FROM cases').fetchone())

    async def test_drift_retries_recovery(self):
        approved = {k:fingerprint(k) for k in ('routes', 'trust', 'certificate', 'policy')}
        events = []
        for _ in range(3):
            self.assertEqual(drift(approved, dict(approved, certificate='other'), self.notices), ['certificate'])
        self.assertEqual(len(self.notices.pending), 1)
        def offline(e):
            events.append(e)
            raise OSError
        self.notices.flush(offline)
        self.notices.flush(offline)
        self.assertEqual(len(events), 1)
        self.clock += timedelta(seconds=2)
        self.notices.flush(offline)
        drift(approved, dict(approved), self.notices)
        self.clock += timedelta(seconds=4)
        self.notices.flush(lambda e: events.append(e) or True)
        self.assertEqual([e['state'] for e in events], ['alert']*3+['recovered'])
        self.assertNotIn('other', json.dumps(events))
        self.notices.observe('controller', True)
        for _ in range(4):
            self.notices.flush(offline)
            self.clock += timedelta(seconds=10)
        self.assertEqual(self.notices.dropped, 1)
        self.assertFalse(self.notices.pending)

    async def test_disconnected_contracts(self):
        pair = Pairing('atlas', 'portal', clock=lambda: self.clock)
        generation = pair.pair('atlas','portal', SCHEMAS)
        for kind, data in dict(inventory=dict(instance='web-01', component='portal', build='demo',
                    observed=stamp(self.clock-timedelta(days=8)),restarted=True),
                incident=dict(case='case-1', status='recovered', evidence='a'*64),
                restriction=dict(owner='operator', approved=True, expires=self.deadline(10), reversal='undo'),
                health=dict(available=True, checked=stamp(self.clock))).items():
            item = dict(tenant='atlas',service='portal',generation=generation,kind=kind,id=kind,data=data)
            with self.assertRaises(Invalid):
                pair.submit(dict(item, tenant='other'))
            pair.submit(item)
            result = pair.receive(kind)['data']
            if kind == 'incident':
                self.assertEqual(result['investigation'], 'open')
            if kind == 'inventory':
                self.assertFalse(result['fresh'])
            if kind == 'restriction':
                self.assertTrue(result['preview_only'])
                pair.submit(dict(item, id='later'))
                self.clock += timedelta(seconds=11)
                with self.assertRaises(Invalid):
                    pair.receive('later')
            with self.assertRaises(Invalid):
                pair.submit(item)
        pair.submit(dict(item,id='held'))
        pair.revoke()
        with self.assertRaises(Invalid):
            pair.receive('held')
        with self.assertRaises(Invalid):
            pair.submit(dict(item,id='disabled'))

    async def test_outages_and_redaction_rotation(self):
        await self.activate()
        with patch('pr0tect.validation.subprocess.run', side_effect=OSError):
            self.assertEqual(evaluate(self.inv,'portal',self.raw,models=True)['status'],'quarantined')
            self.assertEqual((await self.call())[0],403)
        from pr0tect.advisories import refresh
        with self.assertRaises(Invalid):
            refresh(self.inv, 'vendor', 'osv', 'Synthetic', self.home/'missing-feed')
        self.assertEqual((await self.call())[0],403)
        with patch.object(self.inv, '_event', side_effect=sqlite3.OperationalError('full')):
            self.assertEqual((await self.call('GET'))[0],200)
            self.assertEqual((await self.call())[0],403)
            with self.assertRaises(sqlite3.OperationalError):
                self.stage.disable(self.token['data']['digest'])
        self.assertEqual(self.gateway.lost_events, 2)
        secret = 'NEVER-RETAIN-THIS'
        await self.call('POST', '/login?x='+secret, secret.encode(), {'Cookie':secret,'Authorization':secret})
        row = self.inv.events('portal')['events'][0]['metadata']
        self.assertEqual(row['lost_events'], 2)
        self.assertNotIn(secret, json.dumps(row))
        for _ in range(1002):
            self.gateway.record('request', row)
        self.assertEqual(self.inv._db.execute("SELECT count(*) FROM events WHERE kind='request'").fetchone()[0],1000)
        self.origin.close()
        await self.origin.wait_closed()
        self.assertEqual((await self.call('GET'))[0],502)
        self.assertEqual((await self.call())[0],403)
