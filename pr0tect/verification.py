"""Local verification of approved paths and fresh patch evidence. Never change upstream routes."""
import asyncio
import json
from datetime import timedelta

from .offline import INVALID_STATUS
from .coverage import endpoint, evaluate, fingerprint, scope_for
from .exposure import review
from .profile import Invalid, _utc
from .reviews import saved
from .store import stamp


class Verifier:
    def __init__(self, stage):
        self.stage = stage
        self.recent = {}
        self.last = None
        self.next = None
        self.alerts = []

    def scope(self):
        s = self.stage
        s.tick()
        inv = s.inv
        token = s.state['bundle']['data']
        policy = inv.show(s.service, policy=True)
        current = inv.show(s.service)
        actual = scope_for(current, policy, token['rule']['binding']['advisory'],
                           signed_inputs=token['rule']['binding'].get('signed_inputs'))
        if (actual['binding'] == token['rule']['binding'] and s.state['mode'] == 'enforce'
                and not s.state.get('exception')):
            policy['policy'].update(mode='enforce', expires=s.state['until'], rule=token['digest'])
        return scope_for(current, policy, token['rule']['binding']['advisory'],
                           signed_inputs=token['rule']['binding'].get('signed_inputs'))

    def status(self):
        scope = self.scope()
        valid = [o for o in self.recent.values() if o['binding'] == scope['binding']]
        record = evaluate(scope, self.stage.clock(), valid)
        current = fingerprint([record['binding'], record['mode'],
                               [(p['status'], p['reason']) for p in record['paths']]])
        if current != self.last:
            event = dict(at=record['at'], coverage=record['status'], verified=record['passed'],
                         total=record['total'], identity=current)
            self.stage._commit('coverage', self.stage.state, result=event)
            self.alerts.append(event)
            self.alerts = self.alerts[-128:]
            self.last = current
        return record

    async def run(self, probe):
        """Reconcile changes promptly. Probes are selected locally by the lab operator."""
        while True:
            await self.check(probe)
            await asyncio.sleep(1)

    async def check(self, probe, *, changed=False):
        scope = self.scope()
        now = self.stage.clock()
        version = fingerprint([scope, self.stage.state['mode']])
        if changed or not self.next or self.next[0] != version or now >= self.next[1]:
            self.next = (version, now + timedelta(minutes=5))
            if changed:
                self.recent.clear()
            for path in scope['listeners']:
                key = endpoint(path)
                if path['via'] != 'gateway' or not path.get('check'):
                    self.recent.pop(key, None)
                    continue
                try:
                    result = await asyncio.wait_for(probe(key), timeout=3)
                except (OSError, asyncio.TimeoutError):
                    continue  # A lost sample ages out after two intervals.
                token = self.stage.state['bundle']['data']
                good = (result.get('endpoint') == key and result.get('digest') == token['digest']
                        and result.get('revision') == token['revision'] and result.get('denied') is True
                        and result.get('status') == 403)
                self.recent[key] = dict(scope=key[0], host=key[1], port=key[2], binding=scope['binding'],
                                        at=stamp(self.stage.clock()), passed=good, supported=True,
                                        inspected=result.get('inspection') in ('metadata_only', 'json_contract'))
        return self.status()


def begin_retest(stage):
    """Mark an evidence boundary. Older requests in the same second cannot satisfy it."""
    current = stage.inv.show(stage.service)
    original = stage.inv.show(stage.service, stage._current()['rule']['binding']['profile_revision'])
    for key in ('tenant', 'service', 'hostname', 'upstream', 'listeners', 'version_source'):
        if current['profile'][key] != original['profile'][key]:
            raise Invalid('Routing or source changed. Review this deployment separately.')
    if current['revision'] <= original['revision'] or not current['approved_sha256']:
        raise Invalid('A newly approved inventory revision is required.')
    stage._commit('retest', stage.state, inventory=current['revision'], approved=current['approved_sha256'])


def retire(stage, original_id, patched_at, restart_required, restarts, retested, residual, approved):
    """Require a new approved inventory and explicit evidence per component before retirement."""
    inv = stage.inv
    inv.require(admin=True)
    token = stage.state['bundle']['data']
    if (token['digest'] != approved or original_id != token['rule']['review_id']
            or stage.state['mode'] != 'enforce' or type(restart_required) is not bool):
        raise Invalid('Select the approved active rule and restart requirement.')
    stage._current()
    initial = saved(inv, stage.service, original_id)
    latest = review(inv, stage.service, initial['id'])
    now = stage.clock()
    change, tested = _utc(patched_at), _utc(retested)
    boundary = inv._db.execute('''SELECT id,metadata FROM events WHERE tenant=? AND service=?
        AND kind='stage' ORDER BY id DESC LIMIT 1''', stage.scope).fetchone()
    marker = stage.timeline()[-1]
    if (marker['action'] != 'retest' or marker['inventory'] != latest['profile_revision']
            or _utc(marker['at']) < change or marker['digest'] != approved):
        raise Invalid('Begin a retest for this inventory revision.')
    recent = inv._db.execute('''SELECT at,metadata FROM events WHERE tenant=? AND service=?
                AND kind='request' AND id>? ORDER BY id DESC LIMIT 1000''', (*stage.scope, boundary[0]))
    if not any(at <= retested and d.get('trial') == approved and d.get('route') == token['rule']['route']
               and d.get('mode') == 'enforce' and not d.get('gaps') and 200 <= d['status'] < 300
               for at, raw in recent for d in [json.loads(raw)]):
        raise Invalid('A successful lab workflow retest is required.')
    if (not _utc(token['issued']) <= change <= tested <= now or now-tested > timedelta(minutes=10)
            or latest['version_status'] != 'unaffected' or residual != 'reviewed-clear'
            or latest['profile_revision'] <= initial['profile_revision'] or
            any(s['status'] in INVALID_STATUS for s in latest['sources'])):
        raise Invalid('Fresh inventory, resolved exposure and a recent passing retest are required.')
    fields = ('instance', 'component', 'ecosystem', 'package')
    expected = {tuple(r.get(k) for k in fields) for r in initial['instances']}
    actual = {tuple(r.get(k) for k in fields) for r in latest['instances']}
    if not expected or not expected <= actual:
        raise Invalid('Missing previously observed components.')
    for entry in latest['instances']:
        observed = _utc(entry['observed_at'])
        if not change <= observed <= tested or entry['status'] != 'unaffected':
            raise Invalid('Component still unresolved.')
        if restart_required and (entry['instance'] not in restarts or
                not change <= _utc(restarts[entry['instance']]) <= observed):
            raise Invalid('Missing post-update restart.')
    stage._commit('retire', dict(stage.state, mode='retired', exception=None), evidence=fingerprint(
        [latest['instances'], patched_at, restart_required, restarts, retested, residual]),
        investigation='independent', inventory=latest['profile_revision'])
