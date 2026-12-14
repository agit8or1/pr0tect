import asyncio
import hashlib
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilot_support import Canary
from pr0tect.advisories import ingest
from pr0tect.verification import begin_retest
from lab_support import Account, save
from pr0tect import rem0te as remote
from pr0tect.profile import Invalid
from pr0tect.store import utcnow, stamp


class PatchEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.file = root/'packet.json'
        self.account = Account(root/'inventory')
        self.inv = self.enterContext(self.account.open())
        self.now = utcnow()
        self.at = lambda m:stamp(self.now+timedelta(minutes=m))
        profile = json.loads((Path(__file__).resolve().parents[1]/'examples/atlas.json').read_bytes())
        profile['observations'][0].update(build='14393.1234',observed_at=self.at(-3))
        save(self.inv,json.dumps(profile).encode())
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.pins = [k.public_key().public_bytes_raw().hex() for k in self.keys]
        self.approval = dict(tenant='atlas',service='portal',instance='web-01',endpointId='node-1',
            update='KB1234567',request='job-1',ruleDigest='a'*64,approvedAt=self.at(-30),expiresAt=self.at(-5))
        self.report = dict(installedAt=self.at(-20),collectedAt=self.at(-3),patchScannedAt=self.at(-2),
            lastBootAt=self.at(-10),liveSampledAt=self.at(-4),osBuild='14393',osRevision=1234,
            rebootRequired=False,state='verified',updateState='effective',endpointId='node-1',update='KB1234567')

    def packet(self):
        raw = remote.wire('approval',self.approval)
        report = dict(self.report,approvalDigest=hashlib.sha256(raw).hexdigest())
        return dict(approval=self.approval,report=report,approvalSignature=self.keys[0].sign(raw).hex(),
                    reportSignature=self.keys[1].sign(remote.wire('report',report)).hex())

    def assess(self):
        return remote.assess(self.inv,'portal',self.packet(),*self.pins,now=self.now)

    def test_import(self):
        args = SimpleNamespace(file=self.file,service='portal',approver=self.pins[0],reporter=self.pins[1])
        self.file.write_text(json.dumps(self.packet()))
        result = remote.check_file(self.inv,args)
        self.assertEqual(result['status'],'verified')
        self.assertFalse(result['deployment_authorized'])
        self.file.write_text('{"report":1,"report":2}')
        with self.assertRaises(Invalid):
            remote.check_file(self.inv,args)

    def test_separate_approval(self):
        packet = self.packet()
        packet['report']['osRevision']+=1
        with self.assertRaises(Invalid):
            remote.assess(self.inv,'portal',packet,*self.pins)
        for pins in (self.pins[::-1],self.pins[:1]*2):
            with self.assertRaises(Invalid):
                remote.assess(self.inv,'portal',self.packet(),*pins)
        for changes in [dict(tenant='harbor'),dict(expiresAt=self.at(-20)),dict(instance='web-02'),
                        dict(approvedAt=self.at(-15)),dict(endpointId='node-2'),dict(update='KB7654321')]:
            with patch.dict(self.approval,changes),self.assertRaises(Invalid):
                self.assess()

    def test_freshness(self):
        for field in ('collectedAt','patchScannedAt','liveSampledAt'):
            with patch.dict(self.report,{field:self.at(-1441)}):
                self.assertEqual(self.assess()['status'],'unknown')
            with patch.dict(self.report,{field:self.at(1)}),self.assertRaises(Invalid):
                self.assess()
        for changes in [dict(rebootRequired=True),dict(lastBootAt=self.at(-21)),dict(patchScannedAt=self.at(-11)),
                        dict(state='installed_unverified'),dict(updateState='installed')]:
            with patch.dict(self.report,changes):
                self.assertNotEqual(self.assess()['status'],'verified')

    def test_retirement_still_requires_existing_checks(self):
        stage = SimpleNamespace(inv=self.inv,service='portal',clock=lambda:self.now)
        def attempt():
            remote.retire_verified(stage,'review',self.packet(),*self.pins,self.at(-1),'reviewed-clear','a'*64)
        with patch('pr0tect.verification.retire') as retire:
            for changes in [dict(rebootRequired=True),dict(osRevision=1235),dict(liveSampledAt=self.at(0)),
                            dict(patchScannedAt=self.at(-1441)),dict(state='unknown')]:
                with patch.dict(self.report,changes),self.assertRaises(Invalid):
                    attempt()
            retire.assert_not_called()
            attempt()
            retire.assert_called_once_with(stage,'review',self.at(-20),True,{'web-01':self.at(-10)},
                                           self.at(-1),'reviewed-clear','a'*64)


class Retirement(Canary,unittest.IsolatedAsyncioTestCase):
    async def test_signed_retest(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        await self.start_lab()
        await self.activate()
        digest = self.token['data']['digest']
        source = json.loads((Path(__file__).resolve().parents[1]/'examples/atlas-osv.json').read_bytes())
        source['modified'] = '2025-04-01T00:00:00Z'
        source['affected'][0]['database_specific'] = dict(pr0tect_backports=[
            dict(build='14393.1234',reference='Synthetic backport')])
        ingest(self.inv,'vendor','osv','Fictional',json.dumps(source).encode())
        start = utcnow()
        a = dict(tenant=self.inv.tenant,service='portal',instance='web-01',endpointId='node-1',
                 update='KB1234567',request='job-1',approvedAt=stamp(start),ruleDigest=digest,
                 expiresAt=stamp(start+timedelta(minutes=10)))
        keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        pins = [k.public_key().public_bytes_raw().hex() for k in keys]
        raw = remote.wire('approval',a)
        signature = keys[0].sign(raw).hex()
        await asyncio.sleep(2.05)
        observed = stamp(utcnow())
        r = dict(approvalDigest=hashlib.sha256(raw).hexdigest(),installedAt=stamp(start),
                 collectedAt=observed,patchScannedAt=observed,lastBootAt=stamp(start+timedelta(seconds=1)),
                 liveSampledAt=observed,osBuild='14393',osRevision=1234,rebootRequired=False,
                 state='verified',updateState='effective',endpointId='node-1',update='KB1234567')
        doc = self.inv.show('portal')['profile']
        doc['observations'][0].update(build='14393.1234',observed_at=observed)
        save(self.inv,json.dumps(doc).encode(),1)
        self.clock = utcnow()
        begin_retest(self.stage)
        def submit():
            self.clock = utcnow()
            packet = dict(approval=a,report=r,approvalSignature=signature,
                          reportSignature=keys[1].sign(remote.wire('report',r)).hex())
            remote.retire_verified(self.stage,self.review['review_id'],packet,*pins,
                                   stamp(self.clock),'reviewed-clear',digest)
        with self.assertRaises(Invalid):
            submit()
        self.assertEqual((await self.call('GET'))[0],200)
        with patch.dict(r,rebootRequired=True),self.assertRaises(Invalid):
            submit()
        submit()
        self.assertEqual(self.stage.state['mode'],'retired')
