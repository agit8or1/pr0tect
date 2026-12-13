import asyncio
import json
import time
import unittest
from datetime import timedelta
from unittest.mock import patch

from lab_support import save
from pilot_support import Canary
from pr0tect.advisories import ingest
from pr0tect.coverage import fingerprint
from pr0tect.gateway import Gateway
from pr0tect.lab import ROOT
from pr0tect.profile import Invalid
from pr0tect.publisher import delegate, public
from pr0tect.rollout import Stage, health
from pr0tect.store import stamp, utcnow
from pr0tect.verification import Verifier, begin_retest, retire
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Enforcement(Canary, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        await self.start_lab()
        self.digest = self.token['data']['digest']

    async def test_control_diff_and_recovery(self):
        doc = dict(self.inv.show('portal')['profile'], service='control')
        save(self.inv, json.dumps(doc).encode())
        policy = dict(self.inv.show('portal', policy=True)['policy'], service='control')
        self.inv.save_policy(json.dumps(policy).encode(), 0, 'Unchanged control')
        control = Gateway(self.state, self.inv, 'control', self.ca)
        with self.assertRaises(Invalid):
            control.attach(self.stage)
        await control.start()
        self.addAsyncCleanup(control.close)
        with self.assertRaises(Invalid):
            self.stage.promote(fingerprint(self.stage.summary()), self.deadline())
        with self.assertRaises(Invalid):
            self.stage.promote('0'*64, self.deadline())
        await self.activate()
        self.assertEqual([self.decision[k] for k in ('samples', 'matches')], [2, 1])
        self.assertEqual((await self.call(gateway=control))[0], 200)
        for path, data in [('/login', b'fictional'), ('/upload', b'A'*8192), ('/publish', b'{}')]:
            result = await self.call('POST', path, data, {'Content-Type': 'application/json'})
            self.assertEqual((result[0], result[2]), (200, data))
        with patch('pr0tect.gateway.forward', side_effect=AssertionError('denied request forwarded')):
            self.assertEqual((await self.call())[0], 403)
        start = time.perf_counter()
        self.stage.rollback(self.digest, 'false-positive')
        self.assertEqual((await self.call())[0], 200)
        self.assertLess(time.perf_counter()-start, 30)
        with self.assertRaises(Invalid):
            self.stage.monitor(self.bundle(2))
        self.assertEqual([e['action'] for e in self.stage.timeline()],
                         ['monitor', 'promote', 'rollback', 'rejected'])

    async def test_health_and_revocation(self):
        await self.activate()
        base = dict(seconds=60, requests=100, errors=1, p95_ms=10, probe=True)
        self.assertEqual(health(base, {}), ['insufficient'])
        for issue, delta in [('drop', dict(requests=30)), ('spike', dict(requests=201)),
                             ('errors', dict(errors=8)), ('latency', dict(p95_ms=30))]:
            self.assertEqual(health(base, dict(base, **delta)), [issue])
        self.assertEqual(self.stage.compare_health(base, dict(base, probe=False)), ['probe'])
        self.assertEqual((await self.call())[0], 200)
        self.assertEqual(self.stage.state['mode'], 'quarantined')

    async def test_expiry_local_control_and_restart(self):
        await self.activate()
        with self.assertRaises(Invalid):
            self.stage.exception(self.digest, '', self.deadline(40))
        self.stage.exception(self.digest, 'owner', self.deadline(40))
        self.assertEqual((await self.call())[0], 200)
        approved = self.stage.restriction('127.0.0.1', self.deadline(90))
        self.stage.preapprove(approved)
        with self.assertRaises(Invalid):
            self.stage.lockdown('0'*64)
        self.stage.lockdown(fingerprint(approved))
        self.clock += timedelta(seconds=41)
        reopened = Stage(self.inv, 'portal', self.trust, clock=lambda: self.clock)
        self.gateway.attach(reopened)
        self.assertTrue(reopened.decide({}, '127.0.0.2', 1))
        self.assertEqual((await self.call())[0], 403)
        reopened.disable(self.digest)
        self.assertTrue(reopened.decide({}, '127.0.0.2', 1))
        self.assertEqual((await self.call())[0], 200)
        reopened.cancel()
        self.assertFalse(reopened.decide({}, '127.0.0.2', 1))
        reopened.preapprove(approved)
        reopened.lockdown(fingerprint(approved))
        self.clock += timedelta(seconds=50)
        reopened = Stage(self.inv, 'portal', self.trust, clock=lambda: self.clock)
        self.assertFalse(reopened.decide({}, '127.0.0.2', 1))
        self.assertEqual(reopened.timeline()[-1]['action'], 'expire-lockdown')

    async def test_scope_and_revoked_key(self):
        await self.activate()
        replacement = public(Ed25519PrivateKey.generate())
        self.trust.recover(delegate(self.root, 2, replacement, [public(self.publisher)]))
        self.assertEqual((await self.call())[0], 200)
        self.assertEqual(self.stage.timeline()[-1]['action'], 'suspend')
        with self.inv._write():
            self.inv._db.execute("DELETE FROM events WHERE kind='stage' AND id=(SELECT min(id) FROM events WHERE kind='stage')")
        with self.assertRaises(Invalid):
            self.stage.timeline()

    async def test_verifier_loss_change_and_recovery(self):
        await self.activate()
        service = Verifier(self.stage)
        async def check(endpoint):
            status = (await self.call())[0]
            evt = self.inv.events('portal')['events'][0]['metadata']
            return dict(endpoint=endpoint, status=status, digest=evt['trial'], revision=evt['trial_revision'],
                        denied=evt['denied'], inspection=evt['inspection'])
        async def outage(endpoint):
            raise OSError
        async def drift(endpoint):
            return dict(await check(endpoint), digest='different')
        self.assertEqual((await service.check(check))['status'], 'partial')
        for expected in (1, 0):
            self.clock += timedelta(minutes=5)
            self.assertEqual((await service.check(outage))['passed'], expected)
        self.assertEqual((await service.check(check, changed=True))['passed'], 1)
        self.assertEqual((await service.check(drift, changed=True))['passed'], 0)
        self.assertEqual((await service.check(check, changed=True))['passed'], 1)
        self.assertEqual(len(service.alerts), 5)
        self.clock += timedelta(minutes=20)
        self.assertEqual(service.status()['passed'], 0)
        self.assertEqual((await self.call())[0], 200)

    async def test_follow_up_requires_observed_patch_and_restart(self):
        await self.activate()
        self.clock = utcnow()
        at = stamp(self.clock)
        def attempt(restarts):
            self.clock = utcnow()
            retire(self.stage, self.review['review_id'], at, True, restarts, stamp(self.clock), 'reviewed-clear', self.digest)
        with self.assertRaises(Invalid):
            attempt({})
        osv = json.loads((ROOT/'examples/atlas-osv.json').read_bytes())
        osv.update(modified='2025-04-01T00:00:00Z')
        osv['affected'][0]['database_specific'] = dict(pr0tect_backports=[
            dict(build='fixed-build', reference='Lab backport')])
        ingest(self.inv, 'vendor', 'osv', 'Synthetic', json.dumps(osv).encode())
        doc = self.inv.show('portal')['profile']
        doc['observations'][0].update(build='fixed-build', observed_at=at)
        save(self.inv, json.dumps(doc).encode(), 1)
        self.clock = utcnow()
        begin_retest(self.stage)
        with self.assertRaises(Invalid):
            attempt({'web-01': at})
        self.assertEqual((await self.call('GET'))[0], 200)
        with self.assertRaises(Invalid):
            attempt({})
        attempt({'web-01': at})
        self.assertEqual(self.stage.timeline()[-1]['investigation'], 'independent')
        self.assertEqual((await self.call())[0], 200)
