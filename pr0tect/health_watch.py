"""Opt-in checks for the exact HTTPS path approved by the service wizard."""
import asyncio
from collections import deque
from contextlib import suppress
from datetime import timedelta
import hmac
import json
import sqlite3
import ssl
import time
from urllib.parse import urlsplit

import h11

from .profile import Invalid, _utc
from .store import digest, stamp, utcnow
from .transport import Message, Refused, forward

DEADLINE = 12
LIMIT = 100
SUMMARY = '''CREATE TABLE IF NOT EXISTS service_health (
    tenant TEXT, service TEXT, body TEXT NOT NULL, mac TEXT NOT NULL,
    PRIMARY KEY(tenant,service))'''


def interval_seconds(value):
    if type(value) is not int or not 30 <= value <= 3600:
        raise Invalid('Choose an automatic check interval of 30 to 3600 seconds.')
    return value


def approved(inv, service):
    inv.require(admin=True)
    profile = inv.show(service)
    policy = inv.show(service,policy=True)
    row = inv._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                          AND kind='onboarding' ORDER BY id DESC LIMIT 1""",
                          (inv.tenant,service)).fetchone()
    if not row or profile['revision'] != 1 or policy['revision'] != 1:
        raise Invalid('Automatic checks require the original wizard profile and policy.')
    proof = json.loads(row[0])
    routes = policy['policy']['routes']
    if (proof['service'] != service or proof['profile_sha256'] != profile['approved_sha256']
            or proof['hostname'] != profile['profile']['hostname']
            or proof['upstream'] != profile['profile']['upstream']
            or len(routes) != 1 or routes[0]['path'] != proof['path']
            or routes[0]['methods'] != ['GET','HEAD']):
        raise Invalid('The approved health check no longer matches this service.')
    return proof


def latest(inv, service):
    inv.require(admin=True)
    inv.show(service)
    if not inv._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_health'").fetchone():
        return None
    row = inv._db.execute('SELECT body,mac FROM service_health WHERE tenant=? AND service=?',
                          (inv.tenant,service)).fetchone()
    if not row:
        return None
    if not hmac.compare_digest(inv._mac(service,'health-v1',row[0]),row[1]):
        raise Invalid('Health history could not be verified.')
    return json.loads(row[0])


def view(record):
    if not record:
        return dict(state='unchecked',history=[])
    age = utcnow()-_utc(record['checked'])
    if record['state'] != 'stopped' and not timedelta() <= age <= timedelta(seconds=2*record['interval']+DEADLINE):
        return dict(record,state='stale')
    return dict(record)


async def probe(gateway, proof):
    """Compare a single GET on both paths. Keep only the outcome, never response bytes."""
    path = proof['path']
    message = Message(h11.Request(method='GET',target=path.encode(),
                                  headers=[('Host',gateway.host)]),b'')
    class Changed(Exception):
        pass

    def verify(cert):
        if digest(cert) != proof['fingerprint']:
            raise Changed('certificate_changed')

    async def authorize():
        if approved(gateway.inventory,gateway.service) != proof:
            raise Changed('configuration_changed')
        if gateway.traffic.holds:
            raise Changed('paused')

    try:
        direct = await forward(message,gateway.origin,gateway.trust,verified=verify,authorize=authorize)
    except Changed as error:
        return str(error)
    except Invalid:
        return 'configuration_changed'
    except ssl.SSLError:
        return 'origin_tls'
    except (OSError,Refused,h11.ProtocolError):
        return 'origin_unavailable'
    if direct.head.status_code != proof['status']:
        return 'origin_status'
    destination = urlsplit(f'https://{gateway.host}:{gateway.port}')
    receipt = asyncio.get_running_loop().create_future()
    def register(address):
        gateway.health_peers[address] = receipt
    try:
        trust = ssl.create_default_context(cafile=gateway.tls.public_root)
        via = await forward(message,destination,trust,connected=register,authorize=authorize)
        decision = await receipt
    except Changed as error:
        return str(error)
    except Invalid:
        return 'configuration_changed'
    except ssl.SSLError:
        return 'gateway_tls'
    except (OSError,Refused,h11.ProtocolError):
        return 'gateway_unavailable'
    finally:
        for peer, future in list(gateway.health_peers.items()):
            if future is receipt:
                del gateway.health_peers[peer]
    if decision.get('pause_id'):
        return 'paused'
    if (via.head.status_code != direct.head.status_code or via.body != direct.body):
        return 'response_changed'
    if (decision.get('route') != path or decision.get('mode') != 'monitor'
            or decision.get('matches') or decision.get('gaps')
            or decision.get('status') != via.head.status_code):
        return 'policy_mismatch'
    return 'ok'


class Watch:
    def __init__(self, gateway, interval, *, emit=None):
        self.gateway = gateway
        self.inv, self.service = gateway.inventory,gateway.service
        self.interval = interval_seconds(interval)
        self.proof = approved(self.inv,self.service)
        self.record = latest(self.inv,self.service)
        self.emit = emit
        self.task = None
        self.lock = asyncio.Lock()

    def _store(self, reason, ms):
        prior = self.record or {}
        previous = prior.get('state')
        failures = 0 if reason in ('ok','stopped','paused') else prior.get('failures',0)+1
        state = {'ok':'healthy','stopped':'stopped','paused':'paused'}.get(reason,
                 'failing' if failures == 1 else 'down')
        event = None
        if state != previous:
            event = 'recovered' if state=='healthy' and previous in ('down','failing') else state
        now = stamp(utcnow())
        history = deque(prior.get('history',[]),maxlen=12)
        if event:
            history.appendleft(dict(at=now,event=event,reason=reason))
        result = dict(state=state,reason=reason,checked=now,interval=self.interval,
                      last_good=now if state=='healthy' else prior.get('last_good'),failures=failures,
                      history=list(history),ms=ms,service=self.service)
        body = json.dumps(result,sort_keys=True)
        with self.inv._write():
            db = self.inv._db
            db.execute(SUMMARY)
            db.execute('INSERT OR REPLACE INTO service_health VALUES(?,?,?,?)',
                       (self.inv.tenant,self.service,body,self.inv._mac(self.service,'health-v1',body)))
            if event:
                self.inv._event(self.service,'health_transition',dict(history[0],failures=failures))
                scope = self.inv.tenant,self.service
                db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='health_transition'
                    AND id <= (SELECT id FROM events WHERE tenant=? AND service=? AND kind='health_transition'
                    ORDER BY id DESC LIMIT 1 OFFSET ?)""",(*scope,*scope,LIMIT))
        self.record = result
        if event and self.emit:
            self.emit(dict(service=self.service,**history[0]))

    async def check(self):
        async with self.lock:
            start = time.monotonic()
            self.inv.require(admin=True)
            try:
                proof = approved(self.inv,self.service)
            except Invalid:
                reason = 'configuration_changed'
            else:
                if proof != self.proof:
                    reason = 'configuration_changed'
                elif self.gateway.traffic.holds:
                    reason = 'paused'
                else:
                    try:
                        reason = await asyncio.wait_for(probe(self.gateway,proof),DEADLINE)
                    except asyncio.TimeoutError:
                        reason = 'timeout'
            self._store(reason,round((time.monotonic()-start)*1000))
            return self.snapshot()

    def snapshot(self):
        return view(self.record)

    async def _run(self):
        while True:
            await asyncio.sleep(self.interval)
            try:
                await self.check()
            except (Invalid,sqlite3.Error,OSError,KeyError,ValueError) as error:
                self.record = dict(self.record or {},state='unknown',reason='check_unavailable',
                                   checked=stamp(utcnow()),interval=self.interval)
                if self.emit:
                    self.emit(dict(service=self.service,event='unknown',reason='check_unavailable'))
                if isinstance(error,Invalid):
                    return

    async def start(self):
        if self.task:
            raise Invalid('Health checks already scheduled.')
        await self.check()
        self.task = asyncio.create_task(self._run())

    async def close(self):
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task
            self.task = None
            self._store('stopped',None)
