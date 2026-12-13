"""Disconnected integration contracts. No connector, credential, remote action or network client."""
from datetime import timedelta

from .profile import Invalid, _shape, _utc, identifier, note
from .store import utcnow

SCHEMAS = {
    'incident': {'case', 'status', 'evidence'},
    'inventory': {'instance', 'component', 'build', 'observed', 'restarted'},
    'restriction': {'owner', 'approved', 'expires', 'reversal'},
    'health': {'available', 'checked'},
}


class Pairing:
    def __init__(self, tenant, service, clock=utcnow):
        self.scope = (identifier(tenant), identifier(service))
        self.clock = clock
        self.permissions = set()
        self.seen = set()
        self.pending = {}
        self.generation = 0

    def pair(self, tenant, service, capabilities):
        grants = set(capabilities)
        if (tenant, service) != self.scope or not grants <= SCHEMAS.keys():
            raise Invalid('Invalid pairing scope.')
        self.generation += 1
        self.permissions = grants
        self.pending.clear()
        return self.generation

    def revoke(self):
        self.pair(*self.scope, [])

    def _validate(self, event):
        _shape(event, {'tenant', 'service', 'id', 'generation', 'kind', 'data'})
        kind, data = identifier(event['kind']), event['data']
        identifier(event['id'])
        if (kind not in self.permissions or (event['tenant'], event['service']) != self.scope
                or type(event['generation']) is not int or event['generation'] != self.generation):
            raise Invalid('Unpaired, revoked or wrong tenant.')
        _shape(data, SCHEMAS[kind])
        now = self.clock()
        if kind == 'incident':
            identifier(data['case'])
            if (data['status'] not in ('open', 'evidence', 'recovered') or
                    not isinstance(data['evidence'], str) or len(data['evidence']) != 64 or
                    any(ch not in '0123456789abcdef' for ch in data['evidence'])):
                raise Invalid('Supply a bounded incident update.')
        if kind == 'restriction':
            identifier(data['owner'])
            identifier(data['reversal'])
            if data['approved'] is not True or not now < _utc(data['expires']) <= now+timedelta(hours=1):
                raise Invalid('Restriction requires approval, expiry and reversal.')
        if kind == 'inventory':
            identifier(data['instance'])
            identifier(data['component'])
            note(data['build'])
            if type(data['restarted']) is not bool or _utc(data['observed']) > now:
                raise Invalid('Invalid inventory observation.')
        if kind == 'health' and (type(data['available']) is not bool or
                not now-timedelta(minutes=10) < _utc(data['checked']) <= now):
            raise Invalid('Invalid or stale observation.')

    def submit(self, event):
        self._validate(event)
        key = event['id']
        if key in self.seen or len(self.pending) >= 64 or len(self.seen) >= 10000:
            raise Invalid('Duplicate or full test queue.')
        self.seen.add(key)
        self.pending[key] = dict(event, data=dict(event['data']))

    def receive(self, key):
        if key not in self.pending:
            raise Invalid('No pending request.')
        event = self.pending.pop(key)
        self._validate(event)
        kind, data = event['kind'], event['data']
        if kind == 'inventory':
            data['fresh'] = self.clock()-_utc(data['observed']) <= timedelta(days=7)
        if kind == 'incident':
            data['investigation'] = 'open'
        if kind == 'restriction':
            data['preview_only'] = True
        return event
