"""Stage a monitor on loopback, verify the actual request path and admit one reviewed service."""
import asyncio
from contextlib import closing
import hmac
import http.client
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import tempfile
import time
from urllib.parse import urlsplit

from . import access, dependencies, maintenance
from .certificates import lab_name
from .compatibility import compare, PRODUCTS, WORKFLOWS
from .gateway import Gateway
from .health_watch import Watch
from .identity import describe
from .lab import request
from .policy import load_policy
from .profile import Invalid, _origin, _shape, identifier, note
from .store import BASE, UPGRADE, Inventory, digest, stamp, utcnow


def documents(inv, fields, upstream):
    inv.require(admin=True)
    _shape(fields, {'service','hostname','owner','product','build','path'})
    service = identifier(fields['service'])
    hostname = lab_name(fields['hostname'])
    product = fields['product']
    if product not in PRODUCTS:
        raise Invalid('Choose IIS, Apache or Nginx.')
    upstream = _origin(note(upstream))
    target = urlsplit(upstream)
    if target.scheme != 'https' or lab_name(target.hostname) == hostname:
        raise Invalid('Use a separate HTTPS origin with a lab hostname.')
    now = utcnow()
    scope = dict(tenant=inv.tenant,service=service,mode='monitor')
    profile = dict(**scope,hostname=hostname,owner=note(fields['owner']),product=product,
                   upstream=upstream,version_source='manual',reviewed_on=now.date().isoformat(),
                   listeners=[dict(scope='public',host=hostname,port=443,via='unknown'),
                              dict(scope='private',host=target.hostname,port=target.port or 443,via='unknown')],
                   observations=[dict(instance=service,component='web-server',product=product,
                                      build=note(fields['build']),source='manual',observed_at=stamp(now))])
    policy = dict(**scope,version=1,routes=[dict(path=fields['path'],methods=['GET','HEAD'],
                                                 max_bytes=0,content_types=[])])
    raw = json.dumps(profile,sort_keys=True).encode()
    inv.inspect(raw)
    return raw, load_policy(json.dumps(policy).encode(),inv.tenant)


def available(inv, service, host):
    for item in inv.snapshot()['services']:
        profile = item['profile']
        if profile['service'] == service:
            raise Invalid('Service ID already exists. Choose another ID.')
        if profile.get('hostname') == host:
            raise Invalid('Hostname already belongs to another service.')


def staging(db, tenant, raw, policy):
    # Never copy workspace credentials, audit history or customer records into the test.
    db.row_factory = sqlite3.Row
    db.executescript(BASE + UPGRADE)
    seed = secrets.token_bytes(20)
    with db:
        db.execute('INSERT INTO workspace VALUES(1,?)',(tenant,))
        db.execute('INSERT INTO review_keys VALUES(?,?)',(tenant,secrets.token_bytes(32)))
        access.register(db,access.Login(tenant,'wizard',secrets.token_hex(24),
                                        access.totp(seed,int(time.time())//30)),seed)
    inv = Inventory(db,tenant,'wizard')
    inv.apply(raw,0,'Temporary service test',approved=digest(raw))
    inv.save_policy(json.dumps(policy).encode(),0,'Temporary route test')
    return inv


async def check_route(gateway, ca, path):
    """GET only. Never follow redirects, persist content or forward browser credentials."""
    async def get(port, trust, host, headers=None):
        return await asyncio.wait_for(asyncio.to_thread(
            request,port,trust,'GET',path,None,headers,host),6)

    direct = await get(gateway.origin.port or 443,ca,gateway.origin.hostname)
    if not 200 <= direct[0] < 300:
        raise Invalid(f'Origin returned HTTP {direct[0]}. Choose a stable, unauthenticated 2xx health route.')
    db = gateway.inventory._db
    scope = gateway.inventory.tenant,gateway.service
    last = db.execute("SELECT coalesce(max(id),0) FROM events WHERE tenant=? AND service=?",scope).fetchone()[0]
    via = await get(gateway.port,gateway.tls.public_root,gateway.host)
    if not gateway.verified_origin or (direct[0],direct[2]) != (via[0],via[2]):
        raise Invalid('Gateway response differs from the origin. Check the route and TLS trust.')
    wrong = 'unassigned.invalid'
    denied = await get(gateway.port,gateway.tls.public_root,gateway.host,{'Host':wrong})
    if denied[0] != 421:
        raise Invalid('Gateway did not reject a mismatched Host header.')
    rows = db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                       AND kind='request' AND id>? ORDER BY id DESC LIMIT 3""",(*scope,last))
    decisions = [json.loads(row[0]) for row in rows]
    if (len(decisions) != 2 or decisions[0].get('status') != 421
            or decisions[1].get('route') != path or decisions[1].get('status') != via[0]
            or decisions[1].get('mode') != 'monitor' or decisions[1].get('matches')
            or decisions[1].get('gaps') or any(e.get('lost_events') for e in decisions)):
        raise Invalid('No clean monitor decision for the selected route. Review the policy and audit store.')
    cert = describe(gateway.verified_origin[0])
    return dict(status=via[0],refused=denied[0],expires=cert['expires'],fingerprint=cert['sha256'],
                path=path,checked=stamp(utcnow()))


class Wizard:
    def __init__(self, inv, upstream, ca, *, synthetic=False):
        self.inv, self.upstream, self.ca = inv,upstream,Path(ca)
        self.synthetic = synthetic
        self.pending = None

    async def test(self, fields, *, workflows=False):
        self.pending = None
        raw, policy = documents(self.inv,fields,self.upstream)
        profile = json.loads(raw)
        service, host = profile['service'],profile['hostname']
        available(self.inv, service, host)
        path = policy['routes'][0]['path']
        try:
            with tempfile.TemporaryDirectory() as tmp, closing(sqlite3.connect(':memory:')) as db:
                stage = staging(db,self.inv.tenant,raw,policy)
                gateway = Gateway(Path(tmp),stage,service,self.ca)
                await gateway.start()
                try:
                    report = await check_route(gateway,self.ca,path)
                    if workflows:
                        suite = await compare(gateway,self.ca,fixture=None if self.synthetic else profile['product'])
                        failed = [r['label'] for r in suite['results'] if not r['passed']]
                        if failed or suite['passed'] != len(WORKFLOWS):
                            raise Invalid('Compatibility failed. Review ' + ', '.join(failed))
                        report['workflows'] = [r['label'] for r in suite['results']]
                finally:
                    await gateway.close()
        except ssl.SSLCertVerificationError:
            raise Invalid('TLS verification failed. Check the issuer, hostname and certificate dates.') from None
        except (OSError,http.client.HTTPException,asyncio.TimeoutError):
            raise Invalid('Cannot reach the HTTPS lab. Check the listener, CA file and port.') from None
        self.inv.require(admin=True)
        ticket = secrets.token_urlsafe(32)
        report.update(service=service,hostname=host,upstream=profile['upstream'],mode='monitor',
                      source='synthetic' if self.synthetic else 'configured',profile_sha256=digest(raw))
        self.pending = (ticket.encode(),time.monotonic()+120,raw,policy,json.dumps(report),
                        self.inv.tenant,self.inv.user)
        return dict(report,ticket=ticket)

    def save(self, ticket):
        saved,self.pending = self.pending,None
        if (not saved or not isinstance(ticket,str) or not hmac.compare_digest(saved[0],ticket.encode())
                or time.monotonic() >= saved[1] or saved[5:] != (self.inv.tenant,self.inv.user)):
            raise Invalid('Review expired or already used. Test this service again.')
        raw,policy,report = saved[2],saved[3],json.loads(saved[4])
        inv = self.inv
        with inv._write():
            available(inv,report['service'],report['hostname'])
            doc = inv.inspect(raw)['profile']
            inv._insert_revision(doc,0,'Confirmed service wizard',digest(raw))
            inv._insert_revision(policy,0,'Confirmed monitor route',None)
            inv._event(report['service'],'onboarding',dict(report,operator=inv.user))
        return report


async def interactive(inv,args):
    inv.require(admin=True)
    print('Add an HTTPS service • loopback only • monitor mode')
    def ask(name,label):
        return getattr(args,name) or input(label+' ').strip()
    fields = {key:ask(key,label) for key,label in (
        ('service','Service ID'),('owner','Owner'),('hostname','Gateway hostname (.test or .example)'),
        ('product','Server (IIS, Apache or Nginx)'),('build','Observed server build'),
        ('path','Stable GET health path returning 2xx'))}
    wizard = Wizard(inv,ask('upstream','HTTPS lab origin with port'),ask('ca','Trusted origin CA file'))
    print('Testing the health path directly and through a temporary gateway…',flush=True)
    report = await wizard.test(fields,workflows=args.workflows)
    ticket = report.pop('ticket')
    result = dict(report,owner=fields['owner'],product=fields['product'],build=fields['build'],
                  saved=False,listener_started=False)
    if args.test_only:
        return result
    print(json.dumps(result,indent=2))
    if input('Type SAVE to add this monitor configuration, or press Enter to cancel. ') == 'SAVE':
        wizard.save(ticket)
        result['saved'] = True
    return result


class DemoServices:
    """Only the disposable dashboard may start extra listeners, using its own fixed origin."""
    def __init__(self, base):
        self.base = base
        self.wizard = Wizard(base.inventory,base.origin.geturl(),base.tls.public_root,synthetic=True)
        self.records = {}
        self.active = {}
        self.watches = {}
        self.lock = asyncio.Lock()

    def snapshot(self):
        rows = [dict(report,health=self.watches[key].snapshot() if key in self.watches else None,
                     port=self.active[key].port if key in self.active else None)
                for key,report in self.records.items()]
        return dependencies.annotate(self.base.inventory,rows)

    @staticmethod
    def interval(seconds):
        if type(seconds) is not int or seconds not in (0,30,60,300):
            raise Invalid('Choose an available check interval.')
        return seconds

    async def schedule(self,key,seconds):
        await self.stop_watch(key,clear_window=not seconds)
        self.records[key].pop('schedule_error',None)
        if seconds:
            try:
                watch = Watch(self.active[key],seconds)
                await watch.start()
                self.watches[key] = watch
            except (Invalid,sqlite3.Error,OSError):
                self.records[key]['schedule_error'] = 'Monitor running. Automatic checks could not start.'

    async def stop_watch(self,key,*,clear_window=True):
        if clear_window and maintenance.current(self.base.inventory,key):
            maintenance.change(self.base.inventory,key,0)
        watch = self.watches.pop(key,None)
        if watch:
            try:
                await watch.close()
            except (sqlite3.Error,Invalid):
                self.records[key]['error'] = 'Checks ended but the stop could not be recorded.'

    async def close(self):
        for key in list(self.watches):
            await self.stop_watch(key,clear_window=False)
        for listener in list(self.active.values()):
            await listener.close()
        self.active.clear()

    async def action(self, command, obj):
        if self.lock.locked():
            raise Invalid('A service check is in progress. Try again when it finishes.')
        async with self.lock:
            inv = self.base.inventory
            inv.require(admin=True)
            if command in ('dns','mail'):
                if command == 'mail':
                    from .mail_lab import demo
                else:
                    from .dns_lab import demo
                _shape(obj,set())
                try:
                    async with asyncio.timeout(8):
                        result = await demo()
                except (OSError,asyncio.IncompleteReadError,Invalid):
                    if command == 'mail':
                        raise Invalid('Local mail check failed. Retry the exercise.') from None
                    raise Invalid('DNS exercise failed. Check local UDP and TCP availability and retry.') from None
                inv.require(admin=True)
                return result
            if command == 'status':
                _shape(obj,set())
                return dict(services=self.snapshot())
            if command == 'dependencies':
                _shape(obj,{'service','requires'})
                key = identifier(obj['service'])
                targets = obj['requires']
                if (key not in self.records or not isinstance(targets,list)
                        or any(identifier(item) not in self.records for item in targets)):
                    raise Invalid('Choose services in this demo workspace.')
                dependencies.update(inv,key,targets)
                return dict(services=self.snapshot())
            if command == 'maintenance':
                _shape(obj,{'service','minutes'},{'start'})
                key = identifier(obj['service'])
                if key not in self.watches:
                    raise Invalid('Enable automatic checks first.')
                watch = self.watches[key]
                active = watch.in_window()
                maintenance.change(inv,key,obj['minutes'],obj.get('start'))
                if active != watch.in_window():
                    await watch.check()
                return dict(services=self.snapshot())
            if command in ('schedule','check'):
                _shape(obj,{'service','seconds'} if command=='schedule' else {'service'})
                key = identifier(obj['service'])
                if key not in self.active:
                    raise Invalid('Start a monitor before scheduling checks.')
                if command == 'schedule':
                    await self.schedule(key,self.interval(obj['seconds']))
                elif key in self.watches:
                    await self.watches[key].check()
                else:
                    raise Invalid('Enable automatic checks first.')
                return dict(services=self.snapshot())
            if command == 'test':
                self.wizard.pending = None
                if len(self.records) >= 8:
                    raise Invalid('This disposable demo supports eight additional services.')
                if not isinstance(obj,dict) or obj.get('path') not in ('/preview','/_pr0tect_lab/ready','/redirect'):
                    raise Invalid('Choose an existing lab route.')
                return await self.wizard.test(obj,workflows=True)
            if command == 'cancel':
                _shape(obj,{'ticket'})
                if self.wizard.pending and isinstance(obj['ticket'],str) and hmac.compare_digest(
                        self.wizard.pending[0],obj['ticket'].encode()):
                    self.wizard.pending = None
                return dict(cancelled=True)
            seconds = 0
            if command == 'save':
                _shape(obj,{'ticket'},{'seconds'})
                seconds = self.interval(obj.get('seconds',0))
                report = self.wizard.save(obj['ticket'])
                key = report['service']
                self.records[key] = report
            else:
                _shape(obj,{'service'})
                key = identifier(obj['service'])
                if key not in self.records or command not in ('start','stop','retest'):
                    raise Invalid('Unknown service action.')
            if command == 'stop':
                self.records[key].pop('schedule_error',None)
                await self.stop_watch(key)
                if key in self.active:
                    await self.active.pop(key).close()
                return dict(services=self.snapshot())
            if command == 'retest' and key in self.watches and self.watches[key].in_window():
                raise Invalid('End maintenance before retesting the service.')
            if command == 'retest' and key not in self.active:
                raise Invalid('Start this monitor before testing it.')
            if command == 'start' and key in self.active:
                raise Invalid('Monitor already running.')
            gateway = self.active.get(key)
            started = False
            try:
                if gateway is None:
                    gateway = Gateway(self.base.directory,inv,key,self.wizard.ca)
                    await gateway.start()
                    started = True
                proof = await check_route(gateway,self.wizard.ca,self.records[key]['path'])
                if proof['fingerprint'] != self.records[key]['fingerprint']:
                    raise Invalid('The origin certificate changed.')
                inv.require(admin=True)
                self.records[key].update(proof)
                self.records[key].pop('error',None)
                self.active[key] = gateway
                if seconds:
                    await self.schedule(key,seconds)
            except (Invalid,OSError,http.client.HTTPException,asyncio.TimeoutError,sqlite3.Error):
                self.records[key]['error'] = 'Saved but stopped. Check the origin, certificate and health path.'
                await self.stop_watch(key)
                if key in self.active:
                    await self.active.pop(key).close()
            finally:
                if started and key not in self.active:
                    await gateway.close()
            return dict(services=self.snapshot())
