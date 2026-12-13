"""Short-lived identities for isolated pilot exercises only."""
import json
import sqlite3
import tempfile
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lab_support import Account, save
from pr0tect.advisories import ingest
from pr0tect.exposure import review
from pr0tect.lab import HOST, ROOT, profile
from pr0tect.publisher import Trust, delegate, public, publish
from pr0tect.simulation import draft
from pr0tect.store import stamp, utcnow
from pr0tect.validation import evaluate


class Pilot:
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / 'state'
        self.account = Account(self.state)
        session = self.account.open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        self.root, self.publisher = (Ed25519PrivateKey.generate() for _ in range(2))
        self.ledger = sqlite3.connect(self.home / 'ledger')
        self.addCleanup(self.ledger.close)
        self.trust = Trust(self.ledger, public(self.root))
        self.first = delegate(self.root, 1, public(self.publisher), [])
        self.trust.recover(self.first)

    def prepare(self, port=8443):
        save(self.inv, profile(HOST, port))
        policy = json.loads((ROOT / 'examples/portal-policy.json').read_bytes())
        policy['routes'][1]['methods'].append('POST')
        for path in ('/login', '/upload'):
            policy['routes'].append(dict(path=path, methods=['POST'], content_types=[], max_bytes=524288))
        policy['routes'][-1]['inspection_bytes'] = 262144
        self.inv.save_policy(json.dumps(policy).encode(), 0, 'Pilot baseline')
        source = json.loads((ROOT / 'examples/atlas-osv.json').read_bytes())
        source['summary'] = 'UNTRUSTED INSTRUCTIONS DO NOT DISTRIBUTE'
        ingest(self.inv, 'vendor', 'osv', 'Synthetic', json.dumps(source).encode())
        self.review = review(self.inv, 'portal', source['id'], save=True)
        self.rule = draft(self.inv, 'portal', self.review['review_id'], '/preview', ['GET', 'HEAD'],
                          stamp(utcnow() + timedelta(hours=2)))
        self.raw = json.dumps(self.rule).encode()

    def bundle(self, rev=1, models=False):
        self.report = evaluate(self.inv, 'portal', self.raw, models=models)
        return publish(self.inv, 'portal', self.report['id'], self.report['digest'],
                       self.publisher, self.trust, rev)


class Canary(Pilot):
    async def start_lab(self):
        import asyncio
        from pr0tect.certificates import LabTLS
        from pr0tect.gateway import Gateway
        from pr0tect.lab import ORIGIN, echo
        from pr0tect.rollout import Stage
        save(self.inv, profile(ORIGIN, 8443))
        issuer = LabTLS(self.state, self.inv, 'origin')
        issuer.refresh()
        self.origin = await asyncio.start_server(echo, '127.0.0.1', 0, ssl=issuer.context)
        self.addCleanup(self.origin.close)
        port = self.origin.sockets[0].getsockname()[1]
        self.prepare(port)
        self.ca = issuer.public_root
        self.gateway = Gateway(self.state, self.inv, 'portal', self.ca)
        self.clock = utcnow()
        self.stage = Stage(self.inv, 'portal', self.trust, clock=lambda: self.clock)
        self.token = self.bundle()
        self.clock = utcnow()
        self.stage.monitor(self.token)
        self.gateway.attach(self.stage)
        await self.gateway.start()
        self.addAsyncCleanup(self.gateway.close)

    async def call(self, method='POST', path='/preview', body=None, headers=None, gateway=None):
        import asyncio
        from pr0tect.lab import request
        return await asyncio.to_thread(request, (gateway or self.gateway).port, self.ca,
                                       method, path, body, headers)

    def deadline(self, seconds=1800):
        return stamp(self.clock + timedelta(seconds=seconds))

    async def activate(self):
        from pr0tect.coverage import fingerprint
        for verb in ('GET', 'POST'):
            self.assertEqual((await self.call(verb))[0], 200)
        self.decision = self.stage.summary()
        self.stage.promote(fingerprint([self.decision, self.deadline()]), self.deadline())
        self.assertEqual((await self.call())[0], 403)
