"""Explicit, persisted private-origin services. Independent from the replay workspace."""
import asyncio
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit, unquote_to_bytes

import h11
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .admin_security import networks
from .activity import Activity
from . import restrictions, service_checks, fabric
from .dns_gateway import DNS, lookup
from .rd_datagram import Companion
from .management import PRIVATE
from .profile import Invalid, _shape, _unique, identifier
from .transport import Message, Refused, forward, read_request, send_response, values

FIELDS = set('name kind host port address upstream identity allow deny rate methods path cert key ca'.split())
METHODS = {'GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'}
PEM = serialization.Encoding.PEM


def check(ok, reason):
    if not ok:
        raise Invalid(reason)


def validate(c, bind):
    _shape(c, FIELDS)
    identifier(c['name'])
    for k in FIELDS:
        check(type(c[k]) is (int if k in ('rate','port','upstream') else str), 'Check the field types.')
    check(c['kind'] in ('https','tls','tcp','dns','rdudp'), 'Choose HTTPS, TLS, TCP, RD UDP or DNS.')
    check((c['port']==443 and c['kind'] in ('https','tls','tcp') or 1024 <= c['port'] <= 65535 and c['port'] != 8787), 'Choose an unused port from 1024 to 65535 except 8787, or TCP 443.')
    check(1 <= c['upstream'] <= 65535 and 1 <= c['rate'] <= 5000, 'Invalid origin port or connection limit.')
    try:
        ip = ipaddress.IPv4Address(c['address'])
    except ValueError:
        raise Invalid('Enter a private origin IPv4 address.') from None
    check(any(ip in net for net in PRIVATE) and str(ip) != bind, 'Use a separate private origin server.')
    if c['kind'] in ('tcp','dns','rdudp'):
        check(not any(c[k] for k in ('cert','key','ca')), 'Pass-through services do not use certificate files.')
        check(all(any(n.subnet_of(p) for p in PRIVATE) for n in networks(c['allow'])),
              'TCP and DNS require private client networks. Use a VPN for remote access.')
        check(c['kind']!='rdudp' or c['upstream']==3391,'RD Gateway companion requires UDP 3391.')
        check(c['kind']!='dns' or c['upstream']==53,'DNS requires origin UDP port 53.')
    for k in ('host','identity'):
        check(0 < len(c[k]) <= 253 and '.' in c[k] and all(
            re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in c[k].split('.'))
            and not c[k].split('.')[-1].isdigit(), 'Use lowercase DNS names without a scheme or port.')
    check(networks(c['allow']), 'Specify allowed client networks.')
    networks(c['deny'])
    check(set(c['methods'].split()) <= METHODS and 'GET' in c['methods'].split(), 'Select allowed HTTP methods including GET.')
    check(re.fullmatch(r'/[A-Za-z0-9._~/-]{0,511}', c['path']) and '//' not in c['path']
          and '..' not in c['path'], 'Use a simple health path starting with /.')
    check(bool(c['cert']) == bool(c['key']), 'Supply both a PEM chain and a private key or leave both blank.')


def generate(c):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, c['host'][:64])])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(c['host'])]), False)
            .add_extension(x509.BasicConstraints(ca=False,path_length=None), True)
            .sign(key, hashes.SHA256()))
    c['cert'] = cert.public_bytes(PEM).decode()
    c['key'] = key.private_bytes(PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()


def contexts(c, restoring=False):
    if not c['cert']:
        generate(c)
    leaf = x509.load_pem_x509_certificate(c['cert'].encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    host = c['host']
    valid = {host, '*.' + host.partition('.')[2]} if host.count('.') >= 2 else {host}
    check(valid.intersection(n.lower() for n in names.get_values_for_type(x509.DNSName)),
          'Listener certificate does not cover the public name.')
    now = datetime.now(timezone.utc)
    check(restoring or leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc, 'Listener certificate is not currently valid.')
    front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    front.minimum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.NamedTemporaryFile() as bundle:
        bundle.write((c['cert']+'\n'+c['key']).encode())
        bundle.flush()
        front.load_cert_chain(bundle.name, password=lambda:b'')
    def select(connection, name, context):
        if name != host or not leaf.not_valid_before_utc <= datetime.now(timezone.utc) < leaf.not_valid_after_utc:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
    front.sni_callback = select
    trust = ssl.create_default_context(cadata=c['ca'] or None)
    trust.minimum_version = ssl.TLSVersion.TLSv1_2
    return front, trust, leaf


def permitted(req, methods):
    head = req.head
    if head.method.decode('ascii') not in methods:
        return False
    # Reject ambiguous routing, encoded separators, traversal and method override headers.
    path,_,query = head.target.partition(b'?')
    if re.search(rb'[\r\n][ \t]*[A-Za-z0-9_-]+:',unquote_to_bytes(query)):
        return False
    decoded = unquote_to_bytes(path)
    if (re.search(rb'%(?![a-fA-F0-9]{2})|%2[fF]|%5[cC]|%25', path)
            or re.search(rb'[\x00-\x1f\x7f\\\\]|//', decoded)
            or any(s in (b'.',b'..') for s in decoded.split(b'/'))):
        return False
    if any(b'_' in k or k in (b'x-http-method-override', b'x-method-override', b'x-http-method',
            b'x-original-url', b'x-rewrite-url', b'content-encoding') for k,_ in head.headers):
        return False
    return not (req.body and head.method in (b'GET', b'HEAD'))


class Listener:
    def __init__(self, c, bind, restoring=False, firewall=None, activity=None, route=None, network=None):
        self.activity = activity
        self.proposal = self.restriction = None
        self.instance = secrets.token_hex(12)
        self.version = secrets.token_hex(12)
        self.firewall = firewall
        self.route=dict(fabric.DEFAULT,**(route if route is not None else {}))
        self.context=network or dict(tenant='default',network='0.0.0.0/0',address=bind,interface='',public='')
        self.sources=networks(self.context['network'])
        bind=self.context['address']
        self.key=(bind,c['port'],'udp' if c['kind'] in ('dns','rdudp') else 'tcp',self.context['interface'])
        validate(c, bind)
        self.c, self.bind = c, bind
        self.pool=fabric.Pool(self,self.route,PRIVATE)
        self.next_check=0
        self.allow, self.deny = networks(c['allow']), networks(c['deny'])
        self.front = self.trust = self.leaf = None
        self.renewal = ''
        self.bundle_digest = None
        if c['kind'] in ('https','tls'):
            self.front,self.trust,self.leaf = contexts(c,restoring)
            self.active_context = self.front
            self.front.sni_callback = self.sni
        self.origin = urlsplit(f"https://{c['identity']}:{c['upstream']}")
        self.server = None
        self.tasks = set()
        self.checked = self.origin_ms = None
        self.paths = {}
        self.observation = None
        self.routes = None
        self.companion = None
        self.counts = Counter(forwarded=0,blocked=0,errors=0,waf=0)
        self.clients = {}
        self.error = ''

    def sni(self,connection,name,context):
        if name!=self.c['host'] or not self.leaf.not_valid_before_utc <= datetime.now(timezone.utc) < self.leaf.not_valid_after_utc:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        connection.context = self.active_context

    def status(self):
        c = self.c
        public = {k:c[k] for k in FIELDS - {'key','cert','ca'}}
        temporary = self.restriction.document if self.restriction and self.restriction.active() else None
        return dict(public, paused=bool(self.routes and self.routes.customers and self.routes.customers.paused(self)),
                    route=self.route,tenant=self.context['tenant'],bind=self.bind,
                    interface=self.context['interface'],public_ip=self.context['public'],pool=self.pool.nodes,checked=self.checked, origin_ms=self.origin_ms, restriction=temporary, instance=self.instance, version=self.version, running=bool(self.server), error=self.error,renewal=self.renewal,
                    issuer=self.leaf.issuer.rfc4514_string() if self.leaf else None,
                    origin_ca=bool(c['ca']),self_issued=bool(self.leaf and self.leaf.issuer==self.leaf.subject),
                    fingerprint=self.leaf.fingerprint(hashes.SHA256()).hex() if self.leaf else None,
                    expires=self.leaf.not_valid_after_utc.date().isoformat() if self.leaf else None,
                    counts=dict(self.counts), active=len(self.companion.paths) if self.companion else len(self.tasks))

    async def connect(self,node=None):
        if len(self.pool.nodes)>1:
            node=node or self.pool.select(self.route['algorithm']=='weighted')
            return await asyncio.open_connection(node['address'],node['port'],ssl=self.trust,server_hostname=self.c['identity'])
        if self.c['kind']=='tcp':
            return await asyncio.open_connection(self.c['address'],self.c['upstream'])
        return await asyncio.open_connection(self.c['address'], self.c['upstream'], ssl=self.trust,
                                             server_hostname=self.c['identity'])

    async def web(self, req, peer=None, *, identity_only=False,node=None):
        if len(self.pool.nodes)>1:
            if node is None:
                node=self.pool.select(self.route['algorithm']=='weighted',peer)
                node['active']+=1
                try:
                    return await self.web(req,peer,identity_only=identity_only,node=node)
                finally:
                    node['active']-=1
            origin=urlsplit(f"https://{self.c['identity']}:{node['port']}")
            return await forward(req,origin,self.trust,address=node['address'],public_host=self.c['host'],
                                 client_ip=peer,identity_only=identity_only)
        return await forward(req, self.origin, self.trust, address=self.c['address'], public_host=self.c['host'], client_ip=peer, identity_only=identity_only)

    def parent_for(self, peer=None):
        if self.routes is None:
            return None
        parents = [item for item in self.routes.items.values()
                   if item.c['kind']=='tcp' and item.c['upstream']==443
                   and item.route['dispatch']=='dedicated' and item.route['network']==self.route['network']
                   and (not self.route['parent'] or item.c['name']==self.route['parent'])
                   and item.c['host']==self.c['host'] and item.c['address']==self.c['address']]
        if len(parents)!=1 or not parents[0].server:
            return None
        parent=parents[0]
        return parent if peer is None or (peer in parent.paths and not parent.source_denial(peer)) else None

    async def probe(self):
        start = time.perf_counter()
        try:
            if len(self.pool.nodes)>1:
                async def probe_node(node):
                    then=time.perf_counter()
                    try:
                        await asyncio.wait_for(self._probe(node),5)
                        node['successes']+=1
                        ready=node['healthy'] is None or node['healthy'] or node['successes']>=self.route['recovery']
                        node.update(healthy=ready,latency=round(1000*(time.perf_counter()-then),2))
                    except (OSError,Invalid,Refused,asyncio.TimeoutError,h11.ProtocolError):
                        node.update(healthy=False,latency=None,successes=0)
                    node['checked']=int(time.time())
                await asyncio.gather(*(probe_node(n) for n in self.pool.nodes))
                healthy=sum(n['healthy'] is True for n in self.pool.nodes)
                check(healthy,'No healthy backend in this pool.')
                result=f'{healthy} of {len(self.pool.nodes)} backends healthy'
            else:
                result = await self._probe()
                self.pool.nodes[0].update(healthy=True,checked=int(time.time()),latency=round(1000*(time.perf_counter()-start),2))
        except Exception:
            if len(self.pool.nodes)==1:
                self.pool.nodes[0].update(healthy=False,checked=int(time.time()),latency=None)
            self.checked = self.origin_ms = None
            raise
        self.checked = int(time.time())
        self.origin_ms = round((time.perf_counter()-start)*1000,2)
        return result

    async def _probe(self,node=None):
        if self.c['kind']=='rdudp':
            parent = self.parent_for()
            check(parent,'Start a private TCP listener with the same host and origin on upstream 443 first.')
            await parent.probe()
            return 'Paired TCP origin reachable · UDP path requires a native client check'
        if self.c['kind']=='dns':
            question = b''.join(bytes([len(label)])+label.encode() for label in self.c['host'].split('.'))
            query = secrets.token_bytes(2)+bytes.fromhex('01000001000000000000')+question+bytes.fromhex('0000010001')
            answer = await lookup(self.c,query)
            check(answer[3]&15 in (0,3),'DNS server refused the test query or returned an error.')
            return 'DNS reply verified for the configured test name'
        if self.c['kind'] in ('tls','tcp'):
            _, writer = await self.connect(node) if node else await self.connect()
            writer.close()
            return 'TCP port reachable · Protocol unverified' if self.c['kind']=='tcp' else 'Origin TLS identity verified'
        req = Message(h11.Request(method='GET', target=self.c['path'], headers=[('Host', self.c['host'])]), b'')
        response = await self.web(req,node=node) if node else await self.web(req)
        code = response.head.status_code
        check(200 <= code < 400, f'Origin returned HTTP {code}. Choose a health path returning 2xx or 3xx.')
        return f'Origin TLS identity verified · HTTP {code}'

    def record(self, peer, result, reason, status=0, trace=None):
        self.counts[result] += 1
        if reason == 'WAF':
            self.counts['waf'] += 1
        if result=='blocked' and self.routes and self.routes.settings:
            self.routes.settings.blocked()
        if self.activity is not None:
            self.activity.record(self.c, self.instance, peer, result, reason, status, trace)

    def admit(self, peer):
        return not self.denial(peer)

    def source_denial(self, peer):
        ip = ipaddress.IPv4Address(peer)
        if not any(ip in n for n in self.sources) or any(ip in n for n in self.deny) or not any(ip in n for n in self.allow):
            return 'Network policy'
        if self.routes and self.routes.customers:
            why=self.routes.customers.deny(self,ip)
            if why:
                return why
        if self.restriction:
            reason = self.restriction.reason(ip)
            if reason:
                return reason
        return ''

    def denial(self, peer):
        reason = self.source_denial(peer)
        if reason:
            return reason
        now = time.monotonic()
        if len(self.clients) >= 4096:
            self.clients = {k:v for k,v in self.clients.items() if v[0] > now}
        if peer not in self.clients and len(self.clients) >= 4096:
            return 'Client capacity'
        until, used = self.clients.get(peer,(0,0))
        if now >= until:
            until, used = now+60, 0
        self.clients[peer] = until, used+1
        rate=self.c['rate']
        if self.routes and self.routes.customers:
            rate=min(rate,self.routes.customers.limit(self,'rate'))
        return 'Rate limit' if used >= rate else ''

    async def relay(self, reader, writer, idle=300, initial=b''):
        if len(self.pool.nodes)>1:
            node=self.pool.select(self.route['algorithm']=='weighted',writer.get_extra_info('peername')[0])
            node['active']+=1
            try:
                return await self.stream(reader,writer,idle,initial,node)
            finally:
                node['active']-=1
        return await self.stream(reader,writer,idle,initial,None)

    async def stream(self,reader,writer,idle,initial,node):
        upstream, out = await asyncio.wait_for(self.connect(node) if node else self.connect(),10)
        if initial:
            out.write(initial)
        peer = writer.get_extra_info('peername')[0]
        self.paths.setdefault(peer,set()).add(writer)
        self.record(peer, 'forwarded', 'Origin connected')
        loop = asyncio.get_running_loop()
        last = loop.time()

        observation = self.observation
        token = observation.opened() if observation else None
        timed_out = False

        async def copy(src, dst):
            nonlocal last
            while chunk := await src.read(32768):
                dst.write(chunk)
                await asyncio.wait_for(dst.drain(), 30)
                if token:
                    observation.moved(token,1 if src is reader else 2)
                last = loop.time()
            if dst.can_write_eof():
                dst.write_eof()
                return True
            return False

        tasks = {asyncio.create_task(copy(reader,out)), asyncio.create_task(copy(upstream,writer))}
        try:
            pending = tasks
            while pending:
                remaining = idle - (loop.time() - last)
                if remaining <= 0:
                    timed_out = True
                    return
                done, pending = await asyncio.wait(pending, timeout=remaining,
                                                   return_when=asyncio.FIRST_COMPLETED)
                if any(not task.result() for task in done):
                    return
        finally:
            if token:
                observation.closed(token,timed_out)
            self.paths[peer].discard(writer)
            if not self.paths[peer]:
                del self.paths[peer]
            for task in tasks:
                task.cancel()
            out.close()
            await asyncio.gather(*tasks,return_exceptions=True)

    async def exchange(self, reader, writer, trace, parsed=None):
        conn, req = parsed or await read_request(reader, writer, self.c['host'], self.route['public_port'] or self.c['port'])
        trace['route'] = self.activity.route_key(req.head.target) if self.activity else None
        observation = self.observation
        key = service_checks.workflow(req.head) if observation and observation.live() else None
        if self.routes and self.routes.customers and len(req.body)>self.routes.customers.limit(self,'max_body'):
            raise Refused(413)
        if not permitted(req,self.c['methods'].split()):
            if key:
                observation.response(key,None)
            raise Refused(403)
        peer = writer.get_extra_info('peername')[0]
        if not self.firewall:
            raise Refused(503)
        if self.routes and self.routes.settings:
            controls=getattr(self.routes.settings,'intelligence',None)
            if controls:
                reputation=getattr(controls,'reputation',None)
                if reputation and reputation.blocked(self,peer,trace):
                    denied=Refused(403)
                    denied.reason='Reputation list'
                    raise denied
                patch=controls.inspect(self,req.head,trace)
                if patch:
                    denied=Refused(403)
                    denied.reason='Virtual patch '+patch
                    raise denied
            rule = self.routes.settings.match(self.c['name'],req.head)
            if rule:
                if key:
                    observation.response(key,None)
                denied = Refused(403)
                denied.reason = 'Custom rule '+rule
                raise denied
            if controls and getattr(controls,'uploads',None):
                try:
                    await controls.uploads.inspect(self,req,trace)
                except Refused:
                    if key:
                        observation.response(key,None)
                    raise
        async def fetch_origin(identity=False):
            trace['upstream'] = True
            started = time.perf_counter()
            try:
                reply = await self.web(req,peer,identity_only=True) if identity else await self.web(req,peer)
            except ssl.SSLError:
                trace['origin_failure'] = 'TLS'
                raise
            except (OSError,Refused,h11.ProtocolError,asyncio.CancelledError):
                trace['origin_failure'] = 'Connection or protocol'
                raise
            trace.update(origin_ms=round((time.perf_counter()-started)*1000,2),
                         origin_status=reply.head.status_code)
            return reply

        response = None
        async def upstream(ids):
            nonlocal response
            trace['request_ids'] = ids
            response = await fetch_origin(True)
            return response

        inspect = getattr(type(self.firewall),'inspect_service',None)
        if inspect:
            result = await self.firewall.inspect_service(self.c['name'],req,peer,self.bind,self.c['port'],origin=upstream)
            if result['response']:
                trace.update(response=result['response'],response_ids=result['response_ids'])
            trace.update(ids=result['ids'],waf_ms=result['waf_ms'],mode=result['mode'],crs=result['crs'])
            blocked = result['blocked']
        else:
            blocked = await self.firewall.blocked(req,peer,self.bind,self.c['port'])
        if blocked:
            if key:
                observation.response(key,None)
            denied = Refused(403)
            denied.reason = 'WAF'
            raise denied
        if response is None:
            response = await fetch_origin()
        if key:
            observation.response(key,response.head.status_code)
        send_response(writer,conn,response)
        self.record(peer, 'forwarded', 'Origin response', response.head.status_code, trace)
        await writer.drain()

    async def handle(self, reader, writer, parsed=None, initial=b''):
        task = asyncio.current_task()
        if not self.server or not self.server.is_serving():
            writer.close()
            return
        web = self.c['kind'] == 'https'
        trace = dict(start=time.perf_counter())
        status = 0
        peer = writer.get_extra_info('peername')[0]
        customers=self.routes.customers if self.routes else None
        full=customers.capacity(self) if customers else len(self.tasks)>=64
        reason = 'Capacity' if full else self.denial(peer)
        try:
            if reason:
                raise Refused(403)
            self.tasks.add(task)
            if web:
                await asyncio.wait_for(self.exchange(reader,writer,trace,parsed), 20)
            else:
                if initial:
                    await self.relay(reader,writer,initial=initial)
                else:
                    await self.relay(reader,writer)
        except Refused as exc:
            status = exc.status
            reason = reason or getattr(exc, 'reason', None) or {
                403:'Request policy', 413:'Size limit', 421:'Host mismatch', 503:'Inspection unavailable'
            }.get(status, 'Gateway error' if status >= 500 else 'Invalid request')
        except (OSError, h11.ProtocolError, ValueError):
            status, reason = 502, 'Connection or protocol error'
        finally:
            if status:
                self.record(peer, 'blocked' if status < 500 else 'errors', reason, status if web else 0, trace)
                if web and not writer.is_closing():
                    writer.write(f'HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
            self.tasks.discard(task)
            writer.close()

    async def start(self):
        if self.c['kind']=='https':
            check(self.firewall and self.firewall.available,'WAF unavailable. Repair ModSecurity and the OWASP rules first.')
        if self.routes:
            self.routes.fabric.check(self,self.routes.items.get(self.c['name']))
            if self.route['dispatch']!='dedicated':
                front=self.routes.fabric.fronts.setdefault(self.key,fabric.StreamFrontend(self.routes.fabric,self.key))
                await front.attach(self)
                self.error=''
                return
            if self.c['kind']=='https':
                if len(self.pool.nodes)>1 and not any(n['healthy'] for n in self.pool.nodes):
                    await self.probe()
                fronts=self.routes.fabric.fronts
                frontend=fronts.setdefault(self.key,fabric.Frontend(self.routes.fabric,self.key))
                await frontend.attach(self)
                self.error=''
                return
        if self.c['kind']=='rdudp':
            self.server,self.companion = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda:Companion(self),sock=fabric.binding(self))
            self.error = ''
            return
        if self.c['kind']=='dns':
            self.server,_ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda:DNS(self),sock=fabric.binding(self))
            self.error = ''
            return
        if len(self.pool.nodes)>1 and not any(n['healthy'] for n in self.pool.nodes):
            await self.probe()
        self.server = await asyncio.start_server(self.handle,sock=fabric.binding(self),ssl=self.front,
                                                 ssl_handshake_timeout=5 if self.front else None,limit=16384)
        self.error = ''

    async def stop(self):
        if self.observation:
            self.observation.finish('listener stopped')
        if self.server and self.routes and (self.c['kind']=='https' or self.route['dispatch']!='dedicated'):
            await self.routes.fabric.fronts[self.key].detach(self)
        elif self.server:
            self.server.close()
        for task in list(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*list(self.tasks),return_exceptions=True)
        if self.companion:
            for peer in list(self.companion.paths):
                self.companion.drop(peer)
            self.companion = None
        if self.server and self.c['kind'] not in ('dns','rdudp'):
            await self.server.wait_closed()
        self.server = None


class Routes:
    def __init__(self, bind, folder, firewall=None):
        self.firewall = firewall
        self.bind = bind
        self.folder = folder
        folder.mkdir(mode=0o700, exist_ok=True)
        self.customers=None
        self.service_limit=32
        self.security = self.history = None
        self.activity = Activity(folder)
        self.settings = None
        self.items = {}
        self.lock = asyncio.Lock()
        self.pending = {}
        self.failed = []
        self.fabric = fabric.Fabric(self)
        self.renewed = Path('/etc/pr0tect/renewed')

    def snapshot(self):
        return dict(bind=self.bind, customers=sum(k=='customer' for k,t,n in self.customers.data) if self.customers else None, topology=self.fabric.view(),activity=self.activity.summary(), waf=bool(self.firewall and self.firewall.available), services=[s.status() for s in self.items.values()], failed=self.failed)

    def save(self, item, enabled):
        dest = self.folder / (item.c['name']+'.json')
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            path = Path(tmp) / 'route'
            with path.open('x') as f:
                os.fchmod(f.fileno(), 0o600)
                restriction = item.restriction.document if item.restriction and item.restriction.active() else None
                # Old gateways must reject nonlegacy routes rather than bind the default VIP.
                config=dict(item.c,fabric_version=1) if item.route!=fabric.DEFAULT else item.c
                doc=dict(config=config,enabled=enabled,restriction=restriction)
                if item.route!=fabric.DEFAULT:
                    doc['route']=item.route
                json.dump(doc,f)
                check(f.tell()<524288,'Service file too large. Reduce policy or certificate size.')
                f.flush()
                os.fsync(f.fileno())
            os.replace(path,dest)

    def refresh_certificate(self, item, enabled, preview=False):
        if not item.leaf:
            return
        path = self.renewed / (item.c['name']+'.pem')
        try:
            if not path.exists():
                item.bundle_digest = None
                item.renewal = 'Manual · no Certbot deployment'
                return
            check(not path.is_symlink() and path.stat().st_size <= 98304,'Invalid bundle')
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).digest()
            if digest==item.bundle_digest:
                return
            chain,marker,key = raw.partition(b'-----BEGIN PRIVATE KEY-----')
            if not marker:
                raise Invalid('Expected PKCS8 key')
            candidate = dict(item.c,cert=chain.decode(),key=(marker+key).decode())
            ctx,_,leaf = contexts(candidate)
            if leaf.fingerprint(hashes.SHA256())!=item.leaf.fingerprint(hashes.SHA256()):
                check(leaf.not_valid_after_utc > item.leaf.not_valid_after_utc or
                      item.leaf.issuer==item.leaf.subject,'Refusing older certificate')
                previous = item.c
                item.c = candidate
                try:
                    if not preview:
                        self.save(item,enabled)
                except (OSError,ValueError):
                    item.c = previous
                    raise
                item.active_context,item.leaf = ctx,leaf
                item.error = ''
                print('Listener certificate replaced',item.c['name'],flush=True)
            item.bundle_digest = digest
            item.renewal = 'Certbot bundle loaded'
        except (ValueError,OSError,x509.ExtensionNotFound):
            item.bundle_digest = None
            item.renewal = 'Certificate rejected · check name, key and expiry'

    def retire_restriction(self, item, enabled):
        rule = item.restriction
        if not rule or rule.active():
            return
        try:
            self.save(item,enabled)
        except OSError:
            print('Could not remove expired restriction from storage',flush=True)
            return
        item.restriction = None
        if item.observation:
            item.observation.finish('restriction expired')
        if self.history:
            self.history.record('system','Restriction expired',item.c['name'])

    async def renew_loop(self):
        while True:
            await asyncio.sleep(60)
            await self.activity.flush()
            async with self.lock:
                for item in self.items.values():
                    self.retire_restriction(item,bool(item.server))
                    self.refresh_certificate(item,bool(item.server))

    async def restore(self):
        requested=[]
        self.failed.clear()
        for path in sorted(self.folder.glob('*.json')):
            try:
                check(not path.is_symlink() and path.stat().st_size < 512*1024, 'Invalid service file.')
                doc = json.loads(path.read_bytes(), object_pairs_hook=_unique)
                check(path.stem == doc['config']['name'], 'Service name mismatch.')
                route=doc.get('route',{})
                marker=doc['config'].pop('fabric_version',None)
                check(marker in (1,None) and (marker is None or route),'Missing route metadata.')
                check(isinstance(route,dict),'Invalid route metadata.')
                item = Listener(doc['config'],self.bind,restoring=True,firewall=self.firewall,activity=self.activity,
                                route=route,network=self.fabric.context(route.get('network','default')))
                self.fabric.check(item,self.items.get(path.stem))
                item.routes = self
                if doc.get('restriction') is not None:
                    item.restriction = restrictions.Restriction(doc['restriction'],self.security)
                self.items[path.stem] = item
                self.retire_restriction(item,doc['enabled'] is True)
                self.refresh_certificate(item,doc['enabled'] is True)
                if item.leaf and not item.leaf.not_valid_before_utc <= datetime.now(timezone.utc) < item.leaf.not_valid_after_utc:
                    item.error = 'Certificate outside validity period. Edit and replace it.'
                elif doc['enabled'] is True:
                    requested.append(item)
            except (ValueError, KeyError, TypeError, OSError, x509.ExtensionNotFound):
                if path.stem in self.items:
                    self.items[path.stem].error = 'Listener failed to bind. Check the port.'
                else:
                    self.failed.append(path.stem)
        for item in sorted(requested,key=lambda s:s.c['kind']=='rdudp'):
            try:
                check(not self.failed or item.c['kind']!='https' or item.route==fabric.DEFAULT,
                      'Resolve incomplete service records first.')
                await item.start()
            except (OSError,ValueError,Refused,h11.ProtocolError) as exc:
                item.error=str(exc) if isinstance(exc,Invalid) else 'Listener failed to bind. Check address, port and permissions.'

    async def close(self):
        for item in self.items.values():
            await item.stop()
        await self.activity.flush()

    async def request(self, action, raw, session=None):
        if self.lock.locked():
            return dict(error='A service operation is already in progress.')
        async with self.lock:
            try:
                data = json.loads(raw,object_pairs_hook=_unique)
                if action in restrictions.ACTIONS:
                    return restrictions.change(self,action,data,session)
                return await self.change(action,data)
            except Invalid as exc:
                return dict(error=str(exc))
            except ssl.SSLCertVerificationError:
                return dict(error='Origin certificate validation failed. Check its DNS name, expiry and CA chain.')
            except (ssl.SSLError,x509.ExtensionNotFound):
                return dict(error='TLS setup failed. Check the PEM chain, matching unencrypted key and origin TLS support.')
            except (TimeoutError,ConnectionError):
                return dict(error='Origin did not respond. Check its address, port and firewall.')
            except (h11.ProtocolError,Refused):
                return dict(error='Origin did not return a supported HTTP/1.1 response within the size limits.')
            except PermissionError:
                return dict(error='Permission denied. For TCP 443 enable the low-port service capability or use a high port with firewall NAT.')
            except OSError:
                return dict(error='Check the listener port, origin connectivity and local storage.')
            except (ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.SubprocessError):
                return dict(error='Check the service fields and PEM files.')

    async def change(self, action, data):
        self.pending = {k:v for k,v in self.pending.items() if v[0] > time.monotonic()}
        if action=='drain':
            _shape(data,{'name','index','drain'})
            item=self.items[data['name']]
            i=data['index']
            check(type(i) is int and type(data['drain']) is bool and
                  len(item.pool.nodes)>1 and 0<=i<len(item.pool.nodes),'Select a pool member.')
            old=item.route
            draining=set(old['draining'])
            if data['drain']:
                draining.add(i)
            else:
                draining.discard(i)
            item.route=dict(old,draining=sorted(draining))
            try:
                self.save(item,bool(item.server))
            except BaseException:
                item.route=old
                raise
            item.pool.nodes[i]['draining']=data['drain']
            return dict(changed=item.c['name'],**self.snapshot())
        if action in ('rd-test','rd-enable'):
            return await self.rd_pair(action,data)
        if action=='interfaces':
            return dict(interfaces=await asyncio.to_thread(fabric.interfaces))
        if action in ('network-add','network-remove'):
            self.fabric.change(action,data)
            if action=='network-add' and self.customers:
                self.customers.ensure(data['tenant'])
            return self.snapshot()
        if action == 'replace-certificate':
            _shape(data,{'name','expected','fingerprint','cert','key'})
            name = identifier(data['name'])
            item = self.items.get(name)
            check(item and item.leaf and data['expected']==item.version and
                  data['fingerprint']==item.status()['fingerprint'],'Certificate or service changed. Refresh first.')
            check(not (self.renewed/(name+'.pem')).exists(),'This service uses Certbot. Renew its managed bundle.')
            check(all(isinstance(data[k],str) and 0<len(data[k])<=32768 for k in ('cert','key')),
                  'Supply a PEM certificate chain and matching key, each up to 32 KiB.')
            candidate = dict(item.c,cert=data['cert'],key=data['key'])
            validate(candidate,self.bind)
            ctx,_,leaf = contexts(candidate)
            previous = item.c
            item.c = candidate
            try:
                self.save(item,bool(item.server))
            except BaseException:
                item.c = previous
                raise
            item.active_context,item.leaf = ctx,leaf
            item.renewal = 'Manual · no Certbot deployment'
            item.version = secrets.token_hex(12)
            self.pending = {k:v for k,v in self.pending.items() if v[2] is not item}
            return dict(changed=name,**self.snapshot())
        if action == 'application-observe':
            return service_checks.observe(self,data)
        if action == 'application-check':
            return await service_checks.report(self,data)
        if action == 'events':
            _shape(data,set())
            return dict(events=list(self.activity.events), **self.snapshot())
        if action in ('block','unblock','policy'):
            fields = {'allow','deny','methods','rate'}
            _shape(data,{'name','expected'} | (fields if action=='policy' else {'client'}))
            name = identifier(data['name'])
            item = self.items.get(name)
            check(item and data['expected']==item.version, 'Policy changed. Refresh before editing.')
            if action == 'policy':
                check(item.c['kind']=='https' or data['methods']==item.c['methods'],
                      'HTTP methods apply only to HTTPS services.')
                changes = {k:data[k] for k in fields}
            else:
                check(type(data['client']) is str, 'Enter a single IPv4 address.')
                ip = ipaddress.IPv4Address(data['client'])
                single = ipaddress.IPv4Network(str(ip))
                denied = list(item.deny)
                if action == 'block':
                    check(not any(ip in net for net in denied), 'Already blocked by network policy.')
                    check(len(denied)<256, 'Deny list is full.')
                    denied.append(single)
                else:
                    check(single in denied, 'Only an individual address can be unblocked here.')
                    denied = [net for net in denied if net != single]
                    check(not any(ip in net for net in denied), 'A broader network rule still blocks this address.')
                changes = dict(deny=', '.join(map(str,denied)))
            candidate = dict(item.c, **changes)
            validate(candidate,self.bind)
            allow, deny = networks(candidate['allow']), networks(candidate['deny'])
            previous = item.c
            item.c = candidate
            try:
                self.save(item,bool(item.server))
            except BaseException:
                item.c = previous
                raise
            item.allow, item.deny = allow, deny
            if item.observation:
                item.observation.finish('policy changed')
            item.version = secrets.token_hex(12)
            self.pending = {k:v for k,v in self.pending.items() if v[2] is not item}
            if action == 'policy':
                return dict(changed=name, **self.snapshot())
            return dict(changed=name, events=list(self.activity.events), **self.snapshot())
        if action in ('test','revise'):
            check(len(self.pending)<16, 'Pending test limit reached. Wait three minutes.')
            route=data.pop("route",None)
            _shape(data,FIELDS)
            name = identifier(data['name'])
            prior = self.items.get(name)
            if action == 'revise':
                check(prior and not prior.server, 'Stop the existing listener before editing it.')
                check(not any(x.route['parent']==name for x in self.items.values()),
                      'Remove the UDP companion before changing the parent.')
                check(data['kind']==prior.c['kind'],'Create a new service to change the transport protocol.')
                if not data['cert'] and not data['key']:
                    data['cert'],data['key'] = prior.c['cert'],prior.c['key']
                if not data['ca']:
                    data['ca'] = prior.c['ca']
            else:
                check(len(self.items)<self.service_limit and not (self.folder / (name+'.json')).exists(), 'Choose an unused name or check gateway capacity.')
            if route is None:
                route=prior.route if prior else {}
            check(isinstance(route,dict),'Invalid routing fields.')
            network=self.fabric.context(route.get('network','default'))
            if prior:
                check(network['tenant']==prior.context['tenant'],'Create a new service to change tenant.')
            if data['kind']=='https' and not data['cert'] and not data['key']:
                for partner in self.items.values():
                    if (partner.c['kind']=='https' and partner.c['port']==data['port'] and
                        partner.c['host']==data['host'] and partner.route['network']==route.get('network','default')):
                        data.update(cert=partner.c['cert'],key=partner.c['key'])
                        break
            if data['kind']=='rdudp' and not route.get('parent'):
                parents=[i for i in self.items.values() if i.c['kind']=='tcp' and i.c['upstream']==443
                         and i.c['address']==data['address'] and i.c['host']==data['host']
                         and i.route['network']==route.get('network','default')]
                check(len(parents)==1,'Select one dedicated matching TCP parent.')
                route=dict(route,parent=parents[0].c['name'])
            item = Listener(data,self.bind,firewall=self.firewall,activity=self.activity,route=route,network=network)
            if self.customers:
                self.customers.quota(item)
            item.routes = self
            self.fabric.check(item,prior)
            if item.leaf and (self.renewed / (name+'.pem')).exists():
                # Preview the actual deployed identity without persisting a draft.
                self.refresh_certificate(item,False,preview=True)
                check(item.bundle_digest,'Check the Certbot bundle for this service.')
            result = await asyncio.wait_for(item.probe(),8)
            ticket = secrets.token_urlsafe(32)
            self.pending[ticket] = time.monotonic()+180, item, prior
            asyncio.get_running_loop().call_later(180,lambda:self.pending.pop(ticket,None))
            return dict(result=result, ticket=ticket, service=item.status())
        if action == 'enable':
            _shape(data,{'ticket'})
            entry = self.pending.pop(data['ticket'],None)
            check(entry, 'Test the service again. Reviews expire after three minutes.')
            _, item, prior = entry
            name = item.c['name']
            check(self.items.get(name) is prior and (not prior or not prior.server)
                  and (prior or (len(self.items)<self.service_limit and not (self.folder / (name+'.json')).exists())), 'Service changed. Refresh and retest.')
            self.fabric.check(item,prior)
            if self.customers:
                self.customers.quota(item)
            if prior:
                item.restriction = prior.restriction
            await asyncio.wait_for(item.probe(),8)
            await item.start()
            try:
                self.save(item,True)
            except BaseException:
                await item.stop()
                raise
            self.items[name] = item
        elif action == 'status':
            _shape(data,set())
        else:
            _shape(data,{'name'})
            name = identifier(data['name'])
            check(name in self.items, 'Refresh the service list.')
            item = self.items[name]
            if action == 'stop':
                self.save(item,False)
                await item.stop()
            elif action == 'remove':
                check(not item.server, 'Stop the service before removing it.')
                check(not any(x.route['parent']==name for x in self.items.values()),'Remove the UDP companion first.')
                check(not hasattr(type(self.firewall),'inspect_service') or name not in self.firewall.pools,
                      'Restore the default HTTPS policy before removing this service.')
                check(not self.settings or not any(r['service']==name for r in self.settings.config['rules']),
                      'Delete the custom signatures for this service first.')
                (self.folder / (name+'.json')).unlink()
                del self.items[name]
            elif action == 'start':
                check(not item.server, 'Service already active.')
                check(not item.leaf or item.leaf.not_valid_before_utc <= datetime.now(timezone.utc) < item.leaf.not_valid_after_utc,'Replace the expired certificate.')
                await asyncio.wait_for(item.probe(),8)
                await item.start()
                try:
                    self.save(item,True)
                except BaseException:
                    await item.stop()
                    raise
            elif action == 'probe':
                return dict(result=await asyncio.wait_for(item.probe(),8), **self.snapshot())
            elif action == 'certificate':
                check(item.leaf,'No listener certificate for this protocol.')
                return dict(pem=item.leaf.public_bytes(PEM).decode())
            else:
                raise Invalid('Unknown service action.')
        return self.snapshot() if action=='status' else dict(changed=name, **self.snapshot())

    async def rd_pair(self, action, data):
        pending=self.fabric.pending
        now=time.monotonic()
        for key,(until,_) in list(pending.items()):
            if until<=now:
                del pending[key]
        if action=='rd-test':
            _shape(data,{'name','host','network','address','allow','deny','rate','tcp','udp'})
            check(type(data['udp']) is int and len(pending)<16,'Review limit reached or invalid UDP port.')
            network=self.fabric.context(data['network'])
            entries=[]
            for kind,port,upstream in [('tcp',data['tcp'],443),('rdudp',data['udp'],3391)]:
                if kind=='rdudp' and not port:
                    continue
                parent=data['name'] if kind=='rdudp' else ''
                name=identifier(data['name']+('-udp' if parent else ''))
                config=dict(name=name,kind=kind,port=port,upstream=upstream,host=data['host'],
                            identity=data['host'],address=data['address'],allow=data['allow'],deny=data['deny'],
                            rate=data['rate'],methods='GET',path='/',ca='',cert='',key='')
                item=Listener(config,self.bind,firewall=self.firewall,activity=self.activity,
                              route=dict(network=data['network'],parent=parent,public_port=upstream),network=network)
                item.routes=self
                entries.append(item)
        else:
            _shape(data,{'ticket'})
            check(data['ticket'] in pending,'Review expired. Test the RD pair again.')
            _,entries=pending.pop(data['ticket'])
        if self.customers:
            tenant=entries[0].context['tenant']
            self.customers.quota(entries[0])
            check(sum(i.context['tenant']==tenant for i in self.items.values())+len(entries)
                  <=self.customers.customer(tenant)['services'],'Customer quota reached.')
        check(len(entries)+len(self.items)<=self.service_limit,'Service limit exceeded.')
        for item in entries:
            name=item.c['name']
            check(name not in self.items and not (self.folder/(name+'.json')).exists(),'Service ID in use.')
            self.fabric.check(item)
        await asyncio.wait_for(entries[0].probe(),8)
        if action=='rd-test':
            ticket=secrets.token_urlsafe(32)
            pending[ticket]=now+180,entries
            return dict(ticket=ticket,entries=[item.status() for item in entries])
        started=[]
        try:
            for item in entries:
                await item.start()
                started.append(item)
                self.items[item.c['name']]=item
            for item in entries:
                self.save(item,True)
        except BaseException:
            for item in reversed(started):
                await item.stop()
                name=item.c['name']
                self.items.pop(name,None)
                (self.folder/(name+'.json')).unlink(missing_ok=True)
            raise
        return dict(changed=entries[0].c['name'],**self.snapshot())

    async def monitor_pools(self):
        async def poll(service):
            if time.monotonic()<service.next_check:
                return
            service.next_check=time.monotonic()+service.route['interval']
            try:
                await asyncio.wait_for(service.probe(),8)
            except (OSError,ValueError,Refused,h11.ProtocolError,asyncio.TimeoutError):
                pass
        while True:
            samples=[s for s in self.items.values() if s.server and
                     (len(s.pool.nodes)>1 or s.c['kind'] in ('tcp','rdudp'))]
            for n in range(0,len(samples),4):
                await asyncio.gather(*(poll(s) for s in samples[n:n+4]))
            await asyncio.sleep(5)
