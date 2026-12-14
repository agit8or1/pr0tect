"""Operator-controlled inbound holds, scoped to one tenant and one gateway service."""
from collections import OrderedDict
from datetime import timedelta
import hmac
import json
import os
import secrets
import sqlite3
import time
from types import SimpleNamespace

from .monitor import RULE_DIGEST
from .policy import METHODS
from .profile import Invalid, _utc
from .sources import _address
from .store import stamp, utcnow

MINUTES = (5, 15, 30, 60)
MAX_HOLDS = 32
ALERT_LIFE = 900
REASONS = ('Suspicious pattern', 'Unexpected traffic', 'Incident investigation', 'Operator test')


def source_tag(key, sources, peer, headers):
    """Never put a client address or a forwarding header in the response log."""
    try:
        ip = sources.client(peer, headers)[0] if sources else _address(peer)
    except ValueError:
        return None
    return hmac.digest(key, ip.packed, 'sha256').hex() if ip else None


def selection(event, tag):
    return dict(method=event['method'], route=event['route'], matches=event['matches'], tag=tag)


def options(finding):
    choices = {}
    if finding:
        if finding['method'] in METHODS and finding['route']:
            choices['type'] = (finding['method'] + ' ' + finding['route'], 'Traffic type')
        if finding['tag']:
            choices['source'] = (finding['tag'], 'Observed source')
        for rule in finding['matches']:
            choices['signature-' + rule] = (rule, 'Signature')
    choices['service'] = ('all', 'Entire service')
    return choices


def label(scope, target):
    if scope == 'source':
        return 'Source ' + target[:10]
    if scope == 'service':
        return 'All inbound traffic'
    return target


def matches(hold, request):
    scope, target = hold['scope'], hold['target']
    if scope == 'service':
        return True
    if scope == 'source':
        return request['tag'] == target
    if scope == 'type':
        return request['route'] and request['method'] + ' ' + request['route'] == target
    return target in request['matches'] and hold['ruleset'] == RULE_DIGEST


def _history_mac(inv, service, record):
    return inv._mac(service, 'inbound-v1', json.dumps(record, sort_keys=True))


def read_history(inv, service, limit=10):
    """Read authenticated snapshots without starting a controller or expiring holds."""
    inv.require(admin=True)
    rows = inv._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
        AND kind='traffic_change' ORDER BY id DESC LIMIT ?""", (inv.tenant, service, limit))
    result = []
    for row in rows:
        record = json.loads(row[0])
        mac = record.pop('mac', '')
        if not isinstance(mac, str) or not hmac.compare_digest(mac, _history_mac(inv, service, record)):
            raise Invalid('Invalid traffic history.')
        result.append(record)
    return result


class Traffic:
    """One writer per service. Workers see a generation and ask the parent about active holds."""
    def __init__(self, gateway, clock=utcnow):
        self.gw = gateway
        self.inv, self.service, self.clock = gateway.inventory, gateway.service, clock
        self.key = bytes.fromhex(self.inv._mac(self.service, 'source-tag-v1', 'inbound'))
        self.generation = SimpleNamespace(value=0)
        self.holds, self.alerts, self.tickets = {}, OrderedDict(), OrderedDict()
        self.number = 0
        self.owner = None
        self.hits = {}
        self.notify = None

    def start(self, shared=False):
        if self.owner is not None:
            raise Invalid('Response controller already running.')
        fd = os.open(self.gw.directory / ('traffic-' + self.service + '.lock'),
                     os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            try:
                if os.name == 'nt':  # The isolated IIS acceptance runner
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Invalid('Another controller may own this service.') from None
            if shared:
                import multiprocessing
                self.generation = multiprocessing.get_context('spawn').RawValue('Q', 0)
            self.inv._db.execute("""CREATE INDEX IF NOT EXISTS traffic_history
                ON events(tenant,service,id) WHERE kind='traffic_change'""")
            last = self.history(1)
            self.number = last[0]['number'] if last else 0
            self.holds = last[0]['active'] if last else {}
            self.generation.value = self.number if self.holds else 0
            self.owner = fd
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        if self.owner is not None:
            os.close(self.owner)
            self.owner = None
        self.tickets.clear()
        self.alerts.clear()
        self.hits.clear()

    def history(self, limit=10):
        return read_history(self.inv, self.service, limit)

    def _seal(self, record):
        # Inventory events serialize nested keys in alphabetical order.
        return _history_mac(self.inv, self.service, record)

    def _change(self, action, hold, active):
        if self.owner is None:
            raise Invalid('No running gateway.')
        with self.inv._write():
            previous = self.history(1)
            if (previous[0]['number'] if previous else 0) != self.number:
                raise Invalid('Traffic state changed.')
            data = dict(number=self.number+1, action=action, operator=self.inv.user, at=stamp(self.clock()),
                        hold=hold, active=active)
            self.inv._event(self.service, 'traffic_change', dict(data, mac=self._seal(data)))
        self.holds, self.number = active, data['number']
        self.hits.pop(hold['id'], None)
        self.generation.value = self.number if active else 0
        self.tickets.clear()

    def tick(self):
        now = self.clock()
        for key, hold in list(self.holds.items()):
            if hold['expires'] and _utc(hold['expires']) <= now:
                self._change('expire', hold, {k:v for k,v in self.holds.items() if k != key})
        while self.alerts and next(iter(self.alerts.values()))['until'] <= time.monotonic():
            self.alerts.popitem(last=False)

    def observe(self, event, tag):
        if not event.get('matches') or event.get('pause_id'):
            return
        key = secrets.token_hex(12)
        self.alerts[key] = dict(selection(event, tag), at=stamp(self.clock()), until=time.monotonic()+ALERT_LIFE,
                                policy=event['policy_revision'])
        if len(self.alerts) > 128:
            self.alerts.popitem(last=False)
        event['finding'] = key
        if self.notify:
            self.notify(key, event['matches'])

    def decision(self, request):
        now = self.clock()
        pending = []
        for key, hold in self.holds.items():
            if hold['expires'] and now >= _utc(hold['expires']):
                continue
            if not matches(hold, request):
                continue
            if not hold['armed']:
                return key
            if not request.get('recheck'):
                pending.append((key, hold))
        # A request already stopped by another hold cannot fire an armed action.
        for key, hold in pending:
            if (not request['matches'] or hold['policy'] != self.gw.monitor.revision
                    or hold['profile'] != self.gw.revision or hold['ruleset'] != RULE_DIGEST):
                continue
            # Only further detections count. Clean requests from the same source
            # or to the same route never trigger a previously approved action.
            cutoff = time.monotonic()
            hits = [t for t in self.hits.get(key, ()) if cutoff-t < 60]
            self.hits[key] = (hits + [cutoff])[-3:]
            if len(self.hits[key]) == 3:
                activated = dict(hold, armed=False, at=stamp(now),
                                 expires=stamp(now+timedelta(minutes=hold['minutes'])))
                try:
                    self._change('trigger', activated, {**self.holds, key:activated})
                except (Invalid, sqlite3.Error):
                    self.gw.lost_events += 1
                    return 'trigger-audit-failed'
                return key
        return None

    def _version(self):
        return [self.number, self.gw.revision, self.gw.monitor.revision]

    def _finding(self, key):
        if key is None:
            return None
        finding = self.alerts.get(key)
        if not finding or finding['policy'] != self.gw.monitor.revision:
            raise Invalid('Finding expired or policy changed.')
        return finding

    def _label(self, scope, target):
        if scope.startswith('signature-USR-') and self.gw.monitor.custom:
            return self.gw.monitor.custom.labels.get(target, target)
        return label(scope, target)

    def counts(self):
        armed = sum(h['armed'] for h in self.holds.values())
        return dict(armed=armed, paused=len(self.holds)-armed,
                    stopped=any(h['scope'] == 'service' for h in self.holds.values()))

    def state(self):
        self.inv.require(admin=True)
        self.tick()
        def public(item):
            return {k:v for k,v in item.items() if k != 'target'}
        alerts = []
        for key, item in reversed(self.alerts.items()):
            if item['policy'] == self.gw.monitor.revision:
                alerts.append(dict(id=key, at=item['at'], choices=[
                    dict(id=k, label=title, target=self._label(k, target))
                    for k,(target,title) in options(item).items()]))
        history = [dict(action=r['action'], at=r['at'], operator=r['operator'], label=r['hold']['label'])
                   for r in self.history()]
        return dict(tenant=self.inv.tenant, service=self.service, hostname=self.gw.host,
                    operator=self.inv.user, version=self._version(), alerts=alerts, history=history,
                    holds=[public(item) for item in self.holds.values()], reasons=REASONS, minutes=MINUTES)

    def preview(self, session, *, version, finding=None, choice=None, minutes=None, reason=None,
                resume=None, armed=False):
        self.inv.require(admin=True)
        self.tick()
        if self.owner is None or version != self._version():
            raise Invalid('Reload current traffic state.')
        if type(armed) is not bool or armed and (resume is not None or not finding or choice == 'service'):
            raise Invalid('Automatic response requires a scoped finding.')
        if resume is not None:
            if resume not in self.holds or any(v is not None for v in (choice, minutes, finding, reason)):
                raise Invalid('Select one active pause.')
            hold = self.holds[resume]
        else:
            target = options(self._finding(finding)).get(choice)
            if not target or reason not in REASONS or type(minutes) is not int or (
                    minutes not in MINUTES and not (minutes == 0 and choice == 'service')):
                raise Invalid('Select a valid pause.')
            if len(self.holds) >= MAX_HOLDS or any(
                    h['scope'] == choice and h['target'] == target[0] for h in self.holds.values()):
                raise Invalid('That pause is active or the limit was reached.')
            hold = dict(id=secrets.token_hex(12), scope=choice, target=target[0], label=self._label(choice, target[0]),
                        reason=reason, finding=finding, ruleset=RULE_DIGEST, policy=self.gw.monitor.revision,
                        profile=self.gw.revision, owner=self.inv.user, minutes=minutes, armed=armed)
        token = secrets.token_urlsafe(32)
        self.tickets[token] = (session, time.monotonic()+60, version, finding, hold, bool(resume))
        if len(self.tickets) > 32:
            self.tickets.popitem(last=False)
        return dict(ticket=token, label=hold['label'], minutes=hold['minutes'], reason=hold['reason'],
                    action=('cancel' if hold['armed'] else 'resume') if resume else ('arm' if armed else 'pause'),
                    hostname=self.gw.host, scope=hold['scope'],
                    tenant=self.inv.tenant, service=self.service)

    def confirm(self, session, *, ticket, hostname):
        self.inv.require(admin=True)
        self.tick()
        entry = self.tickets.pop(ticket, None)
        if not entry:
            raise Invalid('Review this action again.')
        owner, until, version, finding, hold, resume = entry
        if (not hmac.compare_digest(owner, session) or time.monotonic() >= until
                or version != self._version() or self.gw.host != hostname):
            raise Invalid('Confirmation unavailable.')
        self._finding(finding)
        active = dict(self.holds)
        if resume:
            del active[hold['id']]
        else:
            now = self.clock()
            length = 15 if hold['armed'] else hold['minutes']
            hold = dict(hold, at=stamp(now), expires=stamp(now+timedelta(minutes=length)) if length else None)
            active[hold['id']] = hold
        action = ('cancel' if hold['armed'] else 'resume') if resume else ('arm' if hold['armed'] else 'pause')
        self._change(action, hold, active)
        return self.state()
