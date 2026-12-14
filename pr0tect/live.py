"""Explicit, persisted private-origin services. Independent from the replay workspace."""
import asyncio
from collections import Counter
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import tempfile
import time
from urllib.parse import urlsplit, unquote_to_bytes

import h11
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .admin_security import networks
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
    check(c['kind'] in ('https','tls'), 'Choose HTTPS or TLS.')
    check(1024 <= c['port'] <= 65535 and c['port'] != 8787, 'Choose an unused port from 1024 to 65535 except 8787.')
    check(1 <= c['upstream'] <= 65535 and 1 <= c['rate'] <= 5000, 'Invalid origin port or connection limit.')
    try:
        ip = ipaddress.IPv4Address(c['address'])
    except ValueError:
        raise Invalid('Enter a private origin IPv4 address.') from None
    check(any(ip in net for net in PRIVATE) and str(ip) != bind, 'Use a separate private origin server.')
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
    path = head.target.partition(b'?')[0]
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
    def __init__(self, c, bind, restoring=False):
        validate(c, bind)
        self.c, self.bind = c, bind
        self.allow, self.deny = networks(c['allow']), networks(c['deny'])
        self.front, self.trust, self.leaf = contexts(c, restoring)
        self.origin = urlsplit(f"https://{c['identity']}:{c['upstream']}")
        self.server = None
        self.tasks = set()
        self.counts = Counter()
        self.clients = {}
        self.error = ''

    def status(self):
        c = self.c
        public = {k:c[k] for k in FIELDS - {'key','cert','ca'}}
        return dict(public, running=bool(self.server and self.server.is_serving()), error=self.error,
                    fingerprint=self.leaf.fingerprint(hashes.SHA256()).hex(),
                    expires=self.leaf.not_valid_after_utc.date().isoformat(),
                    counts=dict(self.counts), active=len(self.tasks))

    async def connect(self):
        return await asyncio.open_connection(self.c['address'], self.c['upstream'], ssl=self.trust,
                                             server_hostname=self.c['identity'])

    async def web(self, req, peer=None):
        return await forward(req, self.origin, self.trust, address=self.c['address'], public_host=self.c['host'], client_ip=peer)

    async def probe(self):
        if self.c['kind'] == 'tls':
            _, writer = await self.connect()
            writer.close()
            return 'Origin TLS identity verified'
        req = Message(h11.Request(method='GET', target=self.c['path'], headers=[('Host', self.c['host'])]), b'')
        response = await self.web(req)
        code = response.head.status_code
        check(200 <= code < 400, f'Origin returned HTTP {code}. Choose a health path returning 2xx or 3xx.')
        return f'Origin TLS identity verified · HTTP {code}'

    def admit(self, peer):
        ip = ipaddress.IPv4Address(peer)
        if any(ip in n for n in self.deny) or not any(ip in n for n in self.allow):
            return False
        now = time.monotonic()
        if len(self.clients) >= 4096:
            self.clients = {k:v for k,v in self.clients.items() if v[0] > now}
        if peer not in self.clients and len(self.clients) >= 4096:
            return False
        until, used = self.clients.get(peer,(0,0))
        if now >= until:
            until, used = now+60, 0
        self.clients[peer] = until, used+1
        return used < self.c['rate']

    async def relay(self, reader, writer):
        upstream, out = await self.connect()
        self.counts['forwarded'] += 1
        async def copy(src, dst):
            while chunk := await asyncio.wait_for(src.read(32768), 300):
                dst.write(chunk)
                await dst.drain()
        tasks = [asyncio.create_task(copy(reader,out)), asyncio.create_task(copy(upstream,writer))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            out.close()
            await asyncio.gather(*tasks,return_exceptions=True)

    async def exchange(self, reader, writer):
        conn, req = await read_request(reader, writer, self.c['host'], self.c['port'])
        if not permitted(req,self.c['methods'].split()):
            raise Refused(403)
        response = await self.web(req,writer.get_extra_info('peername')[0])
        send_response(writer,conn,response)
        self.counts['forwarded'] += 1
        await writer.drain()

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        if not self.server or not self.server.is_serving():
            writer.close()
            return
        web = self.c['kind'] == 'https'
        status = 0
        try:
            if len(self.tasks) >= 64 or not self.admit(writer.get_extra_info('peername')[0]):
                raise Refused(403)
            self.tasks.add(task)
            if web:
                await asyncio.wait_for(self.exchange(reader,writer), 20)
            else:
                await asyncio.wait_for(self.relay(reader,writer), 3600)
        except Refused as exc:
            status = exc.status
        except (OSError, h11.ProtocolError, ValueError):
            status = 502
        finally:
            if status:
                self.counts['blocked' if status < 500 else 'errors'] += 1
                if web and not writer.is_closing():
                    writer.write(f'HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
            self.tasks.discard(task)
            writer.close()

    async def start(self):
        self.server = await asyncio.start_server(self.handle,self.bind,self.c['port'],ssl=self.front,
                                                 ssl_handshake_timeout=5,limit=16384)
        self.error = ''

    async def stop(self):
        if self.server:
            self.server.close()
        for task in list(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*list(self.tasks),return_exceptions=True)
        if self.server:
            await self.server.wait_closed()
        self.server = None


class Routes:
    def __init__(self, bind, folder):
        self.bind = bind
        self.folder = folder
        folder.mkdir(mode=0o700, exist_ok=True)
        self.items = {}
        self.lock = asyncio.Lock()
        self.pending = {}
        self.failed = []

    def snapshot(self):
        return dict(bind=self.bind, services=[s.status() for s in self.items.values()], failed=self.failed)

    def save(self, item, enabled):
        dest = self.folder / (item.c['name']+'.json')
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            path = Path(tmp) / 'route'
            with path.open('x') as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(dict(config=item.c, enabled=enabled),f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path,dest)

    async def restore(self):
        for path in sorted(self.folder.glob('*.json')):
            try:
                check(not path.is_symlink() and path.stat().st_size < 512*1024, 'Invalid service file.')
                doc = json.loads(path.read_bytes(), object_pairs_hook=_unique)
                check(path.stem == doc['config']['name'], 'Service name mismatch.')
                item = Listener(doc['config'],self.bind,restoring=True)
                self.items[path.stem] = item
                if not item.leaf.not_valid_before_utc <= datetime.now(timezone.utc) < item.leaf.not_valid_after_utc:
                    item.error = 'Certificate outside validity period. Edit and replace it.'
                elif doc['enabled'] is True:
                    await item.start()
            except (ValueError, KeyError, TypeError, OSError, x509.ExtensionNotFound):
                if path.stem in self.items:
                    self.items[path.stem].error = 'Listener failed to bind. Check the port.'
                else:
                    self.failed.append(path.stem)

    async def close(self):
        for item in self.items.values():
            await item.stop()

    async def request(self, action, raw):
        if self.lock.locked():
            return dict(error='A service operation is already in progress.')
        async with self.lock:
            try:
                data = json.loads(raw,object_pairs_hook=_unique)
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
            except OSError:
                return dict(error='Check the listener port, origin connectivity and local storage.')
            except (ValueError,TypeError,KeyError,RecursionError):
                return dict(error='Check the service fields and PEM files.')

    async def change(self, action, data):
        self.pending = {k:v for k,v in self.pending.items() if v[0] > time.monotonic()}
        if action in ('test','revise'):
            check(len(self.pending)<16, 'Pending test limit reached. Wait three minutes.')
            _shape(data,FIELDS)
            name = identifier(data['name'])
            prior = self.items.get(name)
            if action == 'revise':
                check(prior and not prior.server, 'Stop the existing listener before editing it.')
                if not data['cert'] and not data['key']:
                    data['cert'],data['key'] = prior.c['cert'],prior.c['key']
                if not data['ca']:
                    data['ca'] = prior.c['ca']
            else:
                check(len(self.items)<32 and not (self.folder / (name+'.json')).exists(), 'Choose a unique name. Maximum 32 services.')
            item = Listener(data,self.bind)
            check(all(x is prior or x.c['port'] != data['port'] for x in self.items.values()), 'Port already assigned.')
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
                  and (prior or (len(self.items)<32 and not (self.folder / (name+'.json')).exists()))
                  and all(x is prior or x.c['port'] != item.c['port'] for x in self.items.values()), 'Service changed. Refresh and retest.')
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
                (self.folder / (name+'.json')).unlink()
                del self.items[name]
            elif action == 'start':
                check(not item.server, 'Service already active.')
                check(datetime.now(timezone.utc) < item.leaf.not_valid_after_utc,'Replace the expired certificate.')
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
                return dict(pem=item.leaf.public_bytes(PEM).decode())
            else:
                raise Invalid('Unknown service action.')
        return self.snapshot()
