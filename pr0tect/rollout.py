"""Opt-in, single-service canary for the loopback pilot. Local recovery is independent of the controller."""
import hmac
import json
from datetime import timedelta

from .coverage import fingerprint
from .offline import require_current
from .profile import Invalid, _utc, identifier
from .simulation import _context
from .store import stamp, utcnow
from .validation import assessment, permits


def health(baseline, current):
    """Matched, equal-length observation windows. Missing measurements never imply health."""
    for sample in (baseline, current):
        if (type(sample) is not dict or any(type(sample.get(k)) not in (int, float) or
                not 0 <= sample[k] <= 1e9 for k in ('seconds', 'requests', 'errors', 'p95_ms'))
                or not sample['seconds'] or sample['errors'] > sample['requests']
                or type(sample.get('probe')) is not bool):
            return ['insufficient']
    if baseline['requests'] < 20 or baseline['seconds'] != current['seconds']:
        return ['insufficient']
    issues = []
    if not current['probe']:
        issues.append('probe')
    if current['requests'] > 2 * baseline['requests']:
        issues.append('spike')
    if current['requests'] < baseline['requests'] / 2:
        issues.append('drop')
    if current['requests'] < 20:
        return issues + ['insufficient']
    if current['errors']/current['requests'] > baseline['errors']/baseline['requests'] + .05:
        issues.append('errors')
    if current['p95_ms'] > max(2*baseline['p95_ms'], baseline['p95_ms'] + 5):
        issues.append('latency')
    return issues


def read_stage(inv, service):
    """Return the authenticated record only. Leave live trust and expiry to the gateway."""
    inv.require(admin=True)
    if not inv._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stages'").fetchone():
        return 0, {}
    row = inv._db.execute('SELECT revision,payload,mac FROM stages WHERE tenant=? AND service=?',
                          (inv.tenant, service)).fetchone()
    if not row:
        return 0, {}
    if not hmac.compare_digest(inv._mac(service, 'stage:' + str(row[0]), row[1]), row[2]):
        raise Invalid('Invalid stage state.')
    return row[0], json.loads(row[1])


class Stage:
    """One local writer per service. A separate ledger survives service restore."""
    def __init__(self, inv, service, trust, *, clock=utcnow):
        inv.require(admin=True)
        self.inv, self.service, self.trust = inv, service, trust
        self.scope, self.clock = (inv.tenant, service), clock
        with inv._write():
            inv._db.execute("""CREATE TABLE IF NOT EXISTS stages(
                tenant TEXT, service TEXT, revision INTEGER, payload TEXT, mac TEXT,
                PRIMARY KEY(tenant,service))""")
        self.version, self.state = read_stage(inv, service)
        self.tick()

    def _commit(self, action, state, **detail):
        seq = self.version + 1
        token = state.get('bundle', {}).get('data', {})
        event = dict(action=action, sequence=seq, actor=self.inv.user, at=stamp(self.clock()),
                     digest=token.get('digest'), revision=token.get('revision'),
                     assessment=token.get('assessment'), previous=self.state.get('head'), **detail)
        event['hash'] = self.inv._mac(self.service, 'stage-log', json.dumps(event, sort_keys=True))
        state = dict(state, head=event['hash'])
        raw = json.dumps(state, sort_keys=True)
        with self.inv._write():
            cursor = self.inv._db.execute("""INSERT INTO stages VALUES(?,?,?,?,?)
                ON CONFLICT(tenant,service) DO UPDATE SET revision=excluded.revision,
                payload=excluded.payload,mac=excluded.mac WHERE stages.revision=?""",
                (*self.scope, seq, raw, self.inv._mac(self.service, 'stage:' + str(seq), raw), self.version))
            if not cursor.rowcount:
                raise Invalid('Review the latest local state first.')
            self.inv._event(self.service, 'stage', event)
        self.version, self.state = seq, state

    def timeline(self):
        self.inv.require()
        events, previous = [], None
        for row in self.inv._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                                          AND kind='stage' ORDER BY id""", self.scope):
            item = json.loads(row[0])
            tag = item.pop('hash')
            expected = self.inv._mac(self.service, 'stage-log', json.dumps(item, sort_keys=True))
            if not hmac.compare_digest(tag, expected) or item['previous'] != previous:
                raise Invalid('Broken approval history.')
            previous = tag
            events.append(dict(item, hash=tag))
        if previous != self.state.get('head') or len(events) != self.version:
            raise Invalid('Incomplete approval history.')
        return events

    def monitor(self, bundle):
        self.tick()
        if self.state.get('mode') == 'enforce':
            raise Invalid('Return to the authorized monitor baseline before another trial.')
        try:
            token = self.trust.validate(bundle, *self.scope, self.clock())
            rule = token['rule']
            report = assessment(self.inv, self.service, token['assessment'])
            if (report['status'] != 'reviewable' or report['digest'] != token['digest']
                    or _context(self.inv, self.service, rule['review_id']) != rule['binding']):
                raise Invalid('Review no longer current.')
            require_current(self.inv, rule['binding'], self.clock())
            self.trust.validate(bundle, *self.scope, self.clock(), accept=True)
        except (Invalid, KeyError, TypeError, ValueError):
            self._commit('rejected', self.state, reason='invalid-bundle')
            raise Invalid('Rejected pilot bundle.') from None
        self._commit('monitor', dict(self.state, bundle=json.loads(json.dumps(bundle)), mode='monitor',
                                     start=stamp(self.clock()), until=None, exception=None),
                     advisory=rule['binding']['advisory'], tests=fingerprint(report['results']))

    def _current(self):
        token = self.trust.validate(self.state['bundle'], *self.scope, self.clock())
        require_current(self.inv, token['rule']['binding'], self.clock())
        if not self.trust.active(token):
            raise Invalid('Superseded bundle.')
        return token

    def summary(self):
        self.inv.require()
        token = self._current()
        events = self.inv._db.execute("""SELECT at, metadata FROM events WHERE tenant=? AND service=?
                AND kind='request' ORDER BY id DESC LIMIT 1000""", self.scope)
        rows = [(r[0], json.loads(r[1])) for r in events]
        rows = [(at, d) for at, d in rows if d.get('trial') == token['digest']
                and d.get('trial_revision') == token['revision'] and d['mode'] == 'monitor'
                and d.get('route') == token['rule']['route'] and d.get('gaps') == []]
        result = assessment(self.inv, self.service, token['assessment'])
        return dict(tenant=self.scope[0], service=self.service, revision=token['revision'],
                    digest=token['digest'], first=rows[-1][0] if rows else None,
                    last=rows[0][0] if rows else None, samples=len(rows),
                    matches=sum(d['would_deny'] for _, d in rows),
                    diff=[result['results']['current'], result['results']['proposed']],
                    tests=result['results'], assumptions=result['assumptions'])

    def promote(self, approved, until):
        now = self.clock()
        token = self._current()
        summary = self.summary()
        rule = token['rule']
        if (self.state['mode'] != 'monitor' or fingerprint([summary, until]) != approved or
                not 0 < summary['matches'] < summary['samples'] or
                not now < _utc(until) <= min(_utc(rule['expires']), now + timedelta(hours=1)) or
                _context(self.inv, self.service, rule['review_id']) != rule['binding']):
            raise Invalid('Promotion requires a current scoped diff, observed matches and a deadline.')
        self._commit('promote', dict(self.state, mode='enforce', until=until),
                     approval=approved, expires=until,
                     samples=summary['samples'], matches=summary['matches'])

    def rollback(self, digest, reason):
        if reason not in ('false-positive', 'probe', 'errors', 'latency', 'drop', 'spike'):
            raise Invalid('Unknown recovery reason.')
        if self.state['bundle']['data']['digest'] != digest:
            raise Invalid('Recovery scope mismatch.')
        with self.trust.db:
            self.trust.db.execute('INSERT OR IGNORE INTO quarantine VALUES(?,?,?)', (*self.scope, digest))
        self._commit('rollback', dict(self.state, mode='quarantined', exception=None), reason=reason)

    def compare_health(self, baseline, current):
        issues = health(baseline, current)
        if self.state.get('mode') == 'enforce' and issues and issues[0] != 'insufficient':
            self.rollback(self.state['bundle']['data']['digest'], issues[0])
        return issues

    def exception(self, digest, owner, until):
        self.tick()
        if (self.state.get('mode') != 'enforce' or digest != self._current()['digest'] or
                not self.clock() < _utc(until) <= _utc(self.state['until'])):
            raise Invalid('Invalid exception scope or expiry.')
        request = dict(owner=identifier(owner), expires=until)
        self._commit('exception', dict(self.state, exception=request), **request)

    def disable(self, digest):
        if self.state.get('mode') != 'enforce' or self._current()['digest'] != digest:
            raise Invalid('Select the active rule.')
        self._commit('disable', dict(self.state, mode='disabled', exception=None))

    def restriction(self, source, until):
        # Only a directly observed loopback address is supported. Forwarded headers have no role.
        if source != '127.0.0.1' or not self.clock() < _utc(until) <= self.clock()+timedelta(minutes=15):
            raise Invalid('The recovery source and short deadline are required.')
        return dict(source=source, expires=until, owner=self.inv.user, scope=list(self.scope),
                    impact='Restrict every other direct source. Local management remains available.')

    def preapprove(self, preview):
        if preview != self.restriction(preview['source'], preview['expires']):
            raise Invalid('Restriction changed.')
        self._commit('preapprove', dict(self.state, approved=dict(preview)), profile=fingerprint(preview))

    def lockdown(self, digest):
        approved = self.state.get('approved')
        if not approved or fingerprint(approved) != digest or _utc(approved['expires']) <= self.clock():
            raise Invalid('No matching preapproved restriction.')
        self._commit('lockdown', dict(self.state, lockdown=approved, approved=None),
                     profile=digest, expires=approved['expires'])

    def cancel(self):
        self._commit('cancel', dict(self.state, lockdown=None))

    def tick(self):
        now = self.clock()
        for field in ('exception', 'lockdown', 'approved'):
            value = self.state.get(field)
            if value and _utc(value['expires']) <= now:
                self._commit('expire-' + field, dict(self.state, **{field: None}))
        if self.state.get('mode') in ('monitor', 'enforce'):
            try:
                self._current()
            except Invalid:
                self._commit('suspend', dict(self.state, mode='suspended', exception=None),
                             reason='expired-revoked-or-stale')
            if self.state['mode'] == 'enforce' and _utc(self.state['until']) <= now:
                self._commit('expire-policy', dict(self.state, mode='monitor', exception=None))

    def decide(self, metadata, peer, revision):
        self.tick()
        lock = self.state.get('lockdown')
        if lock and lock['source'] != peer:
            metadata['restriction'] = True
            return True
        if self.state.get('mode') not in ('monitor', 'enforce'):
            return False
        token = self.state['bundle']['data']
        rule = token['rule']
        binding = rule['binding']
        if (revision != binding['profile_revision'] or metadata['policy_revision'] != binding['policy_revision']):
            raise Invalid('Listener revision mismatch.')
        deny = not permits(rule, metadata['route'], metadata['method'])
        enforce = self.state['mode'] == 'enforce' and not self.state.get('exception')
        metadata.update(trial=token['digest'], trial_revision=token['revision'], would_deny=deny,
                        mode='enforce' if enforce else 'monitor', denied=bool(enforce and deny))
        return metadata['denied']
