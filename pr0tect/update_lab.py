"""Disposable signed fixtures only. The dashboard keeps packets and no signing keys."""
from datetime import timedelta
import json
import secrets
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import offline
from .profile import Invalid
from .publisher import public
from .store import stamp, utcnow

SOURCE = 'atlas-vendor'


class UpdateLab:
    def __init__(self, inv, original):
        self.inv = inv
        self.pending = None
        root, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        now = utcnow()
        grant = offline.issue(root, offline.AUTHORITY, SOURCE, 'osv', epoch=1, issuer=public(signer),
                              expires=stamp(now+timedelta(days=30)), revoked=[])
        offline.authorize(inv, SOURCE, 'osv', public(root), grant)

        def signed(raw, number):
            return offline.manifest(signer, SOURCE, 'osv', raw, epoch=1, sequence=number,
                                    terms='Fictional lab data', expires=stamp(now+timedelta(days=2)))

        initial = signed(original, 1)
        first = offline.update(inv, SOURCE, initial, original)
        offline.update(inv, SOURCE, initial, original, approval=first['approval'])
        fixture = json.loads(original)
        fixture.update(modified='2025-01-02T11:00:00Z', summary='Fictional Atlas portal revision two')
        self.raw = json.dumps(fixture).encode()
        self.next = signed(self.raw, 2)
        preview = offline.update(inv, SOURCE, self.next, self.raw)
        self.notice = offline.issue(root, offline.RECALL, SOURCE, 'osv',
                                    sequence=1, withdrawn=[preview['content']])

    def review(self):
        current = next(s for s in offline.status(self.inv) if s['source'] == SOURCE)
        if current['state'] != 'current':
            raise Invalid('There are no current updates for this exercise.')
        if current['sequence'] == 1:
            item = offline.update(self.inv, SOURCE, self.next, self.raw)
            detail = dict(action='import', **item)
        else:
            detail = offline.recall(self.inv, SOURCE, self.notice, preview=True)
            if current['content'] not in detail['targets']:
                raise Invalid('The current input is not the reviewed example.')
            detail.update(action='recall', content=current['content'], sha256=current['sha256'])
        ticket = secrets.token_urlsafe(32)
        self.pending = ticket.encode(), time.monotonic()+90, detail
        return dict(ticket=ticket, **detail)

    def confirm(self, ticket, *, recovery=False):
        pending, self.pending = self.pending, None
        if not pending or not secrets.compare_digest(pending[0],ticket) or pending[1] <= time.monotonic():
            raise Invalid('Refresh the preview.')
        item = pending[2]
        if recovery:
            if item['action'] != 'recall':
                raise Invalid('Review a signed recall before testing recovery.')
            from .recall_sync import _record
            _record(self.inv, SOURCE, None, 'unavailable')
            _record(self.inv, SOURCE, json.dumps(self.notice).encode(), approval=item['approval'])
        elif item['action'] == 'import':
            offline.update(self.inv,SOURCE,self.next,self.raw,approval=item['approval'])
        else:
            offline.recall(self.inv,SOURCE,self.notice,approval=item['approval'])


def review_fixture(db):
    """Two fictional reviewer groups in the disposable dashboard. No network or shared keys."""
    from .collector import Collector
    from .corroboration import ReviewDesk, attest
    from .evidence import encode
    receiver = Collector(db)
    keys = [Ed25519PrivateKey.generate() for _ in range(2)]
    desk = ReviewDesk(receiver, 'lab', {public(key):'lab-'+str(n) for n,key in enumerate(keys)})
    raw = encode(dict(schema='pr0tect-counts-v1', observations=15, methods={'GET':13,'POST':2}, incomplete=0))
    receiver.receive(raw)
    day, checksum = db.execute('SELECT day,checksum FROM pending_counts').fetchone()
    for key in keys:
        desk.submit(attest(key, 'lab', day, raw, 'confirm'))
    return desk, day, checksum
