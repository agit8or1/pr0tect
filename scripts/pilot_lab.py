"""Disposable acceptance run for the signed method trial, separate from unit tests."""
import asyncio
import json
import time
import unittest
from unittest.mock import patch
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilot_support import Canary
from lab_support import save
from pr0tect.gateway import Gateway
from pr0tect.advisories import ingest
from pr0tect.lab import ROOT
from pr0tect.store import utcnow, stamp
from pr0tect.verification import begin_retest, retire
from pr0tect.coverage import fingerprint
from pr0tect.profile import Invalid
from pr0tect.publisher import delegate, public
from pr0tect.rollout import Stage
from pr0tect.validation import evaluate
from pr0tect.verification import Verifier


class Acceptance(Canary, unittest.IsolatedAsyncioTestCase):
    async def test_patch(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        await self.start_lab()
        await self.activate()
        source = json.loads((ROOT / 'examples/atlas-osv.json').read_bytes())
        source['modified'] = '2025-04-01T00:00:00Z'
        source['affected'][0]['database_specific'] = dict(pr0tect_backports=[
            dict(build='fixed-build', reference='Fictional lab fix')])
        ingest(self.inv, 'vendor', 'osv', 'Fictional', json.dumps(source).encode())
        doc = self.inv.show('portal')['profile']
        at = stamp(utcnow())
        doc['observations'].append(dict(doc['observations'][0], instance='web-02'))
        def follow_up(restarts):
            self.clock = utcnow()
            retire(self.stage, self.review['review_id'], at, True, restarts, stamp(self.clock),
                   'reviewed-clear', self.token['data']['digest'])
        for revision, obs in enumerate(doc['observations'], 1):
            obs.update(build='fixed-build', observed_at=at)
            save(self.inv, json.dumps(doc).encode(), revision)
            self.clock = utcnow()
            begin_retest(self.stage)
            self.assertEqual((await self.call('GET'))[0], 200)
            with self.assertRaises(Invalid):
                follow_up({'web-01': at})
        follow_up({'web-01': at, 'web-02': at})
        self.assertEqual(self.stage.timeline()[-1]['investigation'], 'independent')
        print('PATCH_RESULTS partial rejected, missing restart rejected, both verified, investigation independent')

    async def test_lifecycle(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        await self.start_lab()
        profile = dict(self.inv.show('portal')['profile'], service='control')
        save(self.inv, json.dumps(profile).encode())
        policy = dict(self.inv.show('portal', policy=True)['policy'], service='control')
        self.inv.save_policy(json.dumps(policy).encode(), 0, 'Canary control')
        control = Gateway(self.state, self.inv, 'control', self.ca)
        await control.start()
        self.addAsyncCleanup(control.close)
        with self.assertRaises(Invalid):
            control.attach(self.stage)
        original = self.token['data']['digest']
        assisted = evaluate(self.inv, 'portal', self.raw, models=True)
        with patch('pr0tect.validation.MAX_ALLOC', 0):
            self.assertEqual(evaluate(self.inv, 'portal', self.raw)['status'], 'quarantined')
        with patch('pr0tect.validation.MAX_NS', 0):
            self.assertEqual(evaluate(self.inv, 'portal', self.raw)['status'], 'quarantined')
        self.assertEqual(assisted['status'], 'reviewable')
        self.assertEqual(assisted['digest'], original)
        bad = evaluate(self.inv, 'portal', json.dumps(dict(self.rule, methods=['GET'])).encode(), models=True)
        self.assertEqual(bad['status'], 'quarantined')
        self.assertEqual(bad['results']['false_positives'], 1)
        with self.assertRaises(Invalid):
            evaluate(self.inv, 'portal', json.dumps(dict(self.rule, route='/*')).encode())
        with self.assertRaises(Invalid):
            self.stage.monitor(self.token)
        altered = json.loads(json.dumps(self.token))
        altered['data']['revision'] += 1
        with self.assertRaises(Invalid):
            self.stage.monitor(altered)
        await self.activate()
        self.assertEqual((await self.call(gateway=control))[0], 200)
        tested = []
        for route, payload in [('/login', b'synthetic'), ('/upload', b'a'*8192), ('/publish', b'{}')]:
            result = await self.call('POST', route, payload, {'Content-Type': 'application/json'})
            self.assertEqual((result[0], result[2]), (200, payload))
            tested.append(route)
        async def probe(key):
            status = (await self.call())[0]
            item = self.inv.events('portal')['events'][0]['metadata']
            return dict(endpoint=key, digest=item['trial'], revision=item['trial_revision'],
                        denied=item['denied'], status=status, inspection=item['inspection'])
        monitor = Verifier(self.stage)
        self.assertEqual((await monitor.check(probe))['passed'], 1)
        self.clock += timedelta(minutes=10)
        self.assertEqual(monitor.status()['passed'], 0)
        self.assertEqual((await monitor.check(probe, changed=True))['passed'], 1)
        self.stage.exception(original, 'owner', self.deadline(60))
        self.assertEqual((await self.call())[0], 200)
        restriction = self.stage.restriction('127.0.0.1', self.deadline(90))
        self.stage.preapprove(restriction)
        self.stage.lockdown(fingerprint(restriction))
        self.clock += timedelta(seconds=61)
        self.stage = Stage(self.inv, 'portal', self.trust, clock=lambda: self.clock)
        self.gateway.attach(self.stage)
        self.assertTrue(self.stage.decide({}, '127.0.0.2', 1))
        self.assertEqual((await self.call())[0], 403)
        self.clock += timedelta(seconds=30)
        self.assertEqual((await self.call())[0], 403)
        self.assertIsNone(self.stage.state['lockdown'])
        # A synthetic workflow now needs POST. Restore monitor locally without a controller.
        start = time.perf_counter()
        self.stage.rollback(original, 'false-positive')
        self.assertEqual((await self.call())[0], 200)
        elapsed = time.perf_counter()-start
        self.assertLess(elapsed, 30)
        key = Ed25519PrivateKey.generate()
        replacement = dict(self.rule, expires=self.deadline(2900))
        self.raw = json.dumps(replacement).encode()
        self.trust.recover(delegate(self.root, 2, public(key), [public(self.publisher)]))
        with self.assertRaises(Invalid):
            self.trust.recover(self.first)
        with self.assertRaises(Invalid):
            self.trust.validate(self.token, 'atlas', 'portal', self.clock)
        self.publisher = key
        self.stage.monitor(self.bundle(2))
        await self.activate()
        self.stage.disable(self.stage.state['bundle']['data']['digest'])
        self.assertEqual((await self.call())[0], 200)
        self.stage.monitor(self.bundle(3))
        await self.activate()
        baseline = dict(seconds=60, requests=100, errors=0, p95_ms=10, probe=True)
        self.assertEqual(self.stage.compare_health(baseline, dict(baseline, errors=9)), ['errors'])
        self.assertEqual((await self.call())[0], 200)
        print('PILOT_RESULTS', json.dumps(dict(cost=assisted['cost'], roles=len(assisted['roles']),
              reviewed=len(assisted['results']['fixtures']), controls=tested, manual=True,
              verified_paths=[a['verified'] for a in monitor.alerts],
              elapsed_ms=round(elapsed*1000, 2), actions=[e['action'] for e in self.stage.timeline()])))


if __name__ == '__main__':
    unittest.main()
