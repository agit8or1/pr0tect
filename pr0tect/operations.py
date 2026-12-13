"""Local operator evidence, case retention, drift and bounded notification delivery."""
import hmac
import json
import os
import secrets
from collections import deque
from datetime import timedelta

from .coverage import fingerprint
from .evidence import encode
from .profile import Invalid, _utc, identifier
from .store import stamp, utcnow
from .validation import assessment


def _write(path, value):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
        out.write(encode(value))


def timeline(stage, path):
    """Export authenticated decisions and their evidence links, excluding raw service records."""
    inv = stage.inv
    inv.require(admin=True)
    events = stage.timeline()
    tests = {}
    for event in events:
        key = event['assessment']
        if key and key not in tests:
            record = assessment(inv, stage.service, key)
            tests[key] = dict(digest=record['digest'], advisory=record['candidate']['binding']['advisory'],
                              review=record['candidate']['review_id'], tested=record['tested'],
                              results=fingerprint(record['results']), status=record['status'],
                              untested=record['results']['untested'], assumptions=record['assumptions'])
    data = dict(schema='pilot-timeline-v1', tenant=inv.tenant, service=stage.service, at=stamp(stage.clock()),
                operator=inv.user, decisions=events, assessments=tests,
                unverified=sum(p['via'] != 'gateway' or not p.get('check')
                               for p in inv.show(stage.service)['profile']['listeners']))
    digest = fingerprint(data)
    with inv._write():
        inv._event(stage.service, 'timeline_export', dict(operator=inv.user, digest=digest))
    _write(path, dict(data=data, digest=digest, mac=inv._mac(stage.service, 'timeline', digest)))
    return digest


class Cases:
    """One tenant and service. Purge held copies separately from the source retention schedule."""
    def __init__(self, inv, service, clock=utcnow):
        inv.require(admin=True)
        inv.show(service)
        self.inv, self.service, self.clock = inv, service, clock
        self.db = inv._db
        self.scope = (inv.tenant, service)
        with inv._write():
            self.db.execute("""CREATE TABLE IF NOT EXISTS cases(
                tenant TEXT, service TEXT, id TEXT, expires TEXT, payload TEXT, mac TEXT,
                PRIMARY KEY(tenant,service,id))""")
        self.purge()

    def purge(self):
        with self.inv._write():
            expired = self.db.execute('DELETE FROM cases WHERE tenant=? AND service=? AND expires<=?',
                                      (*self.scope, stamp(self.clock()))).rowcount
            if expired:
                self.inv._event(self.service, 'case_expiry', dict(count=expired))

    def _save(self, item, action):
        item['events'].append(dict(at=stamp(self.clock()), actor=self.inv.user, action=action))
        digest = fingerprint(item)
        tag = self.inv._mac(self.service, 'case:' + item['id'], digest)
        with self.inv._write():
            self.db.execute('INSERT OR REPLACE INTO cases VALUES(?,?,?,?,?,?)',
                            (*self.scope, item['id'], item['expires'], encode(item), tag))
            self.inv._event(self.service, 'case_' + action, dict(id=item['id'], operator=self.inv.user,
                                                               sha256=digest))
        return dict(data=item, sha256=digest, mac=tag)

    def open(self, evidence, expires):
        if evidence.inventory is not self.inv or evidence.scope != self.scope:
            raise Invalid('Evidence scope mismatch.')
        if not self.clock() < _utc(expires) <= self.clock()+timedelta(days=30):
            raise Invalid('Set a hold of up to 30 days.')
        rows = evidence.entries()
        if not rows:
            raise Invalid('Select evidence first.')
        entries = [dict(at=r['at'], method=r['method'], status=r['status'],
                        path_class=r['path_class'], sha256=fingerprint(r)) for r in rows]
        item = dict(tenant=self.scope[0], service=self.service, id=secrets.token_hex(16),
                    owner=self.inv.user, expires=expires, entries=entries, events=[], status='open')
        return self._save(item, 'preserve')['data']['id']

    def verify(self, envelope):
        self.inv.require(admin=True)
        item = envelope['data']
        digest = fingerprint(item)
        if (item['tenant'] != self.scope[0] or item['service'] != self.service or
                item['owner'] != self.inv.user or _utc(item['expires']) <= self.clock() or
                digest != envelope['sha256'] or not hmac.compare_digest(
                    self.inv._mac(self.service, 'case:' + item['id'], digest), envelope['mac'])):
            raise Invalid('Case expired, unauthorized or damaged.')
        return item

    def read(self, key):
        self.purge()
        row = self.db.execute('SELECT payload,mac FROM cases WHERE tenant=? AND service=? AND id=?',
                              (*self.scope, identifier(key))).fetchone()
        if not row:
            raise Invalid('Case unavailable.')
        item = json.loads(row[0])
        if item['id'] != key:
            raise Invalid('Wrong case.')
        return self.verify(dict(data=item, sha256=fingerprint(item), mac=row[1]))

    def export(self, key, path):
        result = self._save(self.read(key), 'export')
        _write(path, result)
        return result['sha256']

    def close(self, key, disposition):
        case = self.read(key)
        if case['status'] != 'open' or disposition not in ('resolved', 'false-positive', 'inconclusive'):
            raise Invalid('Review the investigation separately.')
        self._save(dict(case, status=disposition), 'close')


class Notices:
    """Local, non-durable notifications. Inject an authorized destination explicitly."""
    def __init__(self, tenant, service, clock=utcnow):
        self.scope = (identifier(tenant), identifier(service))
        self.clock, self.active = clock, {}
        self.pending = deque(maxlen=64)
        self.dropped = 0

    def observe(self, kind, finding):
        identifier(kind)
        digest = fingerprint(finding) if finding else None
        if self.active.get(kind) == digest:
            return
        if len(self.pending) == self.pending.maxlen:
            self.dropped += 1
        self.active[kind] = digest
        self.pending.append((dict(tenant=self.scope[0], service=self.scope[1], at=stamp(self.clock()),
                                  kind=kind, state='alert' if finding else 'recovered', digest=digest),
                             0, self.clock()))

    def flush(self, deliver):
        while self.pending and self.pending[0][2] <= self.clock():
            notice, attempts, _ = self.pending.popleft()
            try:
                if deliver(dict(notice)) is True:
                    continue
            except OSError:
                pass
            attempts += 1
            if attempts == 3:
                self.dropped += 1
                continue
            self.pending.appendleft((notice, attempts, self.clock()+timedelta(seconds=2**attempts)))
            break


def drift(expected, observed, notices):
    keys = ('routes', 'trust', 'certificate', 'policy')
    changed = [k for k in keys if not expected.get(k) or expected[k] != observed.get(k)]
    notices.observe('configuration', {k: fingerprint(observed.get(k)) for k in changed})
    return changed
