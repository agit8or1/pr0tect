"""Explicit non-authenticating checks against one saved, trusted service."""
import asyncio
import time
import re
import secrets
import h11
from .profile import Invalid, identifier, _shape
from .transport import Message, Refused

EXCHANGE = ('owa','autodiscover','Microsoft-Server-ActiveSync')


async def health(item, directory):
    req = Message(h11.Request(method='GET',target='/'+directory+'/healthcheck.htm',
                              headers=[('Host',item.c['host'])]), b'')
    started = time.monotonic()
    try:
        response = await asyncio.wait_for(item.web(req),6)
        status = response.head.status_code
    except (Refused, OSError, ValueError, h11.ProtocolError):
        status = None
    return dict(component=directory,http=status,accessible=status==200,
                milliseconds=round(1000*(time.monotonic()-started)))


async def report(routes, data):
    _shape(data,{'name','expected','build','client','product'})
    item = routes.items.get(identifier(data['name']))
    if not item or data['expected']!=item.version:
        raise Invalid('The service changed. Refresh and try again.')
    versions(data)
    service = item.c
    result = dict(service=service['name'],product=data['product'],server_build=data['build'],
                  client_version=data['client'],at=int(time.time()),running=bool(item.server))
    if data['product']=='exchange' and service['kind']=='https':
        result['checks'] = await asyncio.gather(*(health(item,d) for d in EXCHANGE))
        result['unverified'] = ['OWA authentication and message readback','Autodiscover settings',
                                'Initial and incremental synchronization','SMTP','Opaque transports']
    elif data['product']=='rd' and service['kind']=='tcp' and service['upstream']==443:
        await asyncio.wait_for(item.probe(),6)
        companion=any(c.server and c.c['kind']=='rdudp' and c.parent_for() is item for c in routes.items.values())
        result.update(tcp_origin_reachable=True,udp_companion_listening=companion,
                      unverified=['RD Gateway sign-in','Long session','Reconnect','UDP client path'],
                      excluded=['Desktop contents'])
    else:
        raise Invalid('Choose an HTTPS service for Exchange or a private TCP service on origin 443 for RD Gateway.')
    return result


# Only counts from the current listener lifetime. Never retain URLs, headers, peers or payloads.
WORKFLOWS = ('owa','sign_in','sign_out','autodiscover','sync_options','sync_post')


def workflow(head):
    path = head.target.partition(b'?')[0].lower()
    if path.endswith(b'/healthcheck.htm'):
        return None
    if path == b'/owa/auth.owa' and head.method == b'POST':
        return 'sign_in'
    if path in (b'/owa/logoff.owa',b'/owa/auth/logoff.aspx'):
        return 'sign_out'
    if path.startswith(b'/owa/') or path == b'/owa':
        return 'owa'
    if path == b'/autodiscover/autodiscover.xml' and head.method == b'POST':
        return 'autodiscover'
    if path == b'/microsoft-server-activesync':
        return {b'OPTIONS':'sync_options',b'POST':'sync_post'}.get(head.method)


class Observation:
    """A bounded, in-memory view of one administrator-requested client exercise."""
    def __init__(self, product, build, client, version):
        self.version = version
        self.run = secrets.token_hex(12)
        self.start = time.monotonic()
        self.end = self.start + 7200
        self.finished = None
        self.label = dict(product=product,server_build=build,client_version=client,started=int(time.time()))
        self.web = {name:dict(success=0,redirect=0,challenge=0,other=0,denied=0) for name in WORKFLOWS}
        self.active = {}
        self.transport = dict(opened=0,closed=0,idle_timeouts=0,bidirectional=0,
                              longest_seconds=0,udp_sent=0,udp_received=0)

    def live(self):
        return self.finished is None and time.monotonic() < self.end

    def finish(self, reason):
        if self.finished is None:
            now = time.monotonic()
            self.finished = 'expired' if now >= self.end else reason
            self.end = min(self.end,now)

    def response(self, key, status):
        if key and self.live():
            field = ('denied' if status is None else 'success' if 200 <= status < 300 else
                     'redirect' if 300 <= status < 400 else 'challenge' if status == 401 else 'other')
            self.web[key][field] += 1

    def opened(self):
        if not self.live():
            return None
        token = object()
        self.active[token] = [time.monotonic(),0]
        self.transport['opened'] += 1
        return token

    def moved(self, token, direction):
        if token in self.active and self.live():
            entry = self.active[token]
            if entry[1] != 3:
                entry[1] |= direction
                if entry[1] == 3:
                    self.transport['bidirectional'] += 1

    def closed(self, token, idle):
        if token in self.active and self.live():
            started,_ = self.active.pop(token)
            stats = self.transport
            stats['closed'] += 1
            stats['idle_timeouts'] += int(idle)
            stats['longest_seconds'] = max(stats['longest_seconds'],int(time.monotonic()-started))

    def snapshot(self):
        if not self.live():
            self.finish('expired')
        now = min(self.end,time.monotonic())
        data = dict(self.label,run=self.run,state=self.finished or 'observing',elapsed_seconds=int(now-self.start),
                    native_verified=False)
        if self.label['product'] == 'exchange':
            data['workflows'] = {k:dict(v) for k,v in self.web.items()}
        else:
            stats = dict(self.transport,active=len(self.active))
            for start,_ in self.active.values():
                stats['longest_seconds'] = max(stats['longest_seconds'],int(now-start))
            data['transport'] = stats
        return data


def observe(routes, data):
    action = data.get('action') if isinstance(data,dict) else None
    fields = {'name','expected','action'}
    if action == 'start':
        fields.update(('build','client','previous'))
    if action == 'stop':
        fields.add('previous')
    _shape(data,fields)
    item = routes.items.get(identifier(data['name']))
    if not item or data['expected'] != item.version:
        raise Invalid('Service changed. Refresh and reopen the checks.')
    current = item.observation
    if action in ('start','stop') and data['previous'] != (current.run if current else None):
        raise Invalid('Observation changed. Refresh before continuing.')
    if current and current.version != item.version:
        current.finish('policy changed')
    if action == 'start':
        versions(data)
        if not item.server:
            raise Invalid('Start the listener before observing client traffic.')
        if current and current.live():
            raise Invalid('An observation is already running. Refresh to view it.')
        if item.c['kind'] == 'https':
            product = 'exchange'
        elif item.c['kind'] == 'tcp' and item.c['upstream'] == 443:
            product = 'rd'
        else:
            raise Invalid('Choose an HTTPS service or TCP relay to port 443.')
        current = item.observation = Observation(product,data['build'],data['client'],item.version)
    elif action == 'stop' and current:
        current.finish('stopped')
    elif action != 'read':
        raise Invalid('No matching observation.')
    result = dict(service=item.c['name'], observation=current.snapshot() if current else None)
    if action != 'read':
        result['change'] = action
    return result


def versions(data):
    if not all(isinstance(data[k],str) and re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){1,5}',data[k])
               for k in ('build','client')):
        raise Invalid('Use numeric server and client versions, including a dot.')
