"""Explicit HTTP and HTTPS routes for the authenticated installation. Independent of Atlas."""
import asyncio
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import h11
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

from .custom import CustomRules, rule_id, validate as validate_custom
from .policy import literal_path
from .sources import Sources
from . import web_signatures
from .management import PRIVATE
from .profile import Invalid
from .transport import (MAX_HEADERS, IdleClose, Message, OriginSession, Refused, _tokens,
                        forward, read_request, send_response)

SESSION_REQUESTS = 32
NEXT_REQUEST_TIMEOUT = 5
HEALTH_INTERVAL = 60
HEALTH_STALE = 180
HEALTH_CONCURRENCY = 4
REVIEW_TTL = 120

LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
FIELDS = {'host', 'address', 'port', 'listen', 'mode', 'profile', 'cert', 'key', 'ca'}


class FieldError(Invalid):
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field


def web_rules(rules):
    if type(rules) is not list or len(rules) > 16:
        raise Invalid('A listener supports up to 16 rules.')
    paths = set()
    for rule in rules:
        if (type(rule) is not dict or not literal_path(rule.get('route')) or
                rule.get('kind') not in ('request', 'json') or
                (rule.get('kind') == 'json' and rule.get('method') != 'POST')):
            raise Invalid('Use a literal path and select a request or POST JSON rule.')
        paths.add(rule['route'])
    validate_custom(rules, paths, ('GET', 'HEAD', 'POST'))
    return CustomRules(rules)


def source_policy(settings):
    if type(settings) is not dict or set(settings) != {'allow', 'reputation', 'countries', 'allow_countries'}:
        raise Invalid('Review the source networks and country controls.')
    policy = Sources(dict(settings, snapshot='listener', trusted_proxies=[]))
    if any(n.version != 4 for n in (*policy.allowed, *policy.reputation, *policy.geo)):
        raise Invalid('This listener accepts IPv4 source networks only.')
    if policy.allowed_countries and not policy.allowed_countries.intersection(policy.geo.values()):
        raise Invalid('Map at least one network to an allowed country before enabling the country list.')
    return policy


def validate(cfg, local):
    if (type(cfg) is not dict or set(cfg) - {'rules', 'protocol', 'sources', 'screen', 'paused', 'probe_path'} != FIELDS or
            any(type(cfg[k]) is not str for k in FIELDS)):
        raise Invalid('Complete all service fields.')
    if type(cfg.get('probe_path', '/')) is not str or not literal_path(cfg.get('probe_path', '/')):
        raise FieldError('probe_path', 'Enter a literal health path such as /health, with no query, fragment, traversal or encoded characters.')
    if 'paused' in cfg and cfg['paused'] is not True:
        raise Invalid('Invalid saved pause state.')
    if 'screen' in cfg and cfg['screen'] != web_signatures.PACK:
        raise Invalid('Unknown request indicator pack. Check the saved build and settings.')
    if 'sources' in cfg:
        source_policy(cfg['sources'])
    if cfg.get('protocol', 'https') not in ('https', 'http'):
        raise Invalid('Choose HTTP or HTTPS.')
    if cfg.get('protocol') == 'http' and any(cfg[k] for k in ('cert', 'key', 'ca')):
        raise Invalid('HTTP services cannot use certificate files.')
    host = cfg['host']
    if len(host) > 253 or not re.fullmatch(rf'(?:{LABEL}\.)+{LABEL}', host) or host.split('.')[-1].isdigit():
        raise FieldError('host', 'Enter a DNS name such as app.example.com without https:// or a path.')
    try:
        ip = ipaddress.IPv4Address(cfg['address'])
    except ValueError:
        raise FieldError('address', 'Enter the private IPv4 address of your server.') from None
    if not any(ip in net for net in PRIVATE) or str(ip) == local:
        raise FieldError('address', 'Use a separate server on a private network, not this gateway.')
    for field, lower in [('port', 1), ('listen', 1024)]:
        if not re.fullmatch('[1-9][0-9]{0,4}', cfg[field]) or not lower <= int(cfg[field]) <= 65535:
            label = 'Server port' if field == 'port' else 'Gateway port'
            raise FieldError(field, f'{label} must be a number from {lower} through 65535.')
    if cfg['listen'] == '8787':
        raise FieldError('listen', 'Port 8787 is reserved for administration. Try 8443.')
    if cfg['mode'] not in ('monitor', 'block') or cfg['profile'] not in ('read', 'forms'):
        raise Invalid('Select a protection mode and a web policy.')


def origin_trust(cfg):
    if cfg.get('protocol', 'https') == 'http':
        return None
    return 'private' if cfg['ca'] else 'system'


def certificate_bundle(text, field, message):
    """Require a bounded PEM certificate-only bundle, without other material."""
    if (type(text) is not str or not 0 < len(text) <= 20000 or
            not re.fullmatch(r'\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+'
                             r'-----END CERTIFICATE-----\s*)+', text, re.ASCII)):
        raise FieldError(field, message)
    try:
        certs = x509.load_pem_x509_certificates(text.encode('ascii'))
        if not 1 <= len(certs) <= 16 or len(certs) != text.count('-----BEGIN CERTIFICATE-----'):
            raise ValueError()
        return certs
    except (ValueError, UnsupportedAlgorithm):
        raise FieldError(field, message) from None


def replacement_issuer(text):
    """Accept only public CA certificates, never private keys or leaf pins."""
    message = 'Choose a PEM bundle containing only public CA certificates (no private keys), up to 20 KB.'
    certs = certificate_bundle(text, 'ca', message)
    try:
        for cert in certs:
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError()
        bundle = b''.join(cert.public_bytes(Encoding.PEM) for cert in certs).decode('ascii')
        if len(bundle) > 20000:
            raise ValueError()
        return bundle
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm):
        raise FieldError('ca', message) from None


def validate_identity_upload(cert, key):
    """Validate new material before creating TLS contexts or contacting a destination.

    Keep contexts() compatible with existing saved routes; only new uploads
    must meet this stricter file separation requirement.
    """
    chain = certificate_bundle(cert, 'cert',
        'Choose a PEM certificate chain (certificates only, no private keys), up to 20 KB. Put the website certificate first.')
    message = 'Choose one matching, unencrypted PEM private key, up to 20 KB. Do not upload a certificate or combined file here.'
    if (type(key) is not str or not 0 < len(key) <= 20000 or
            not re.fullmatch(r'\s*-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY|DSA PRIVATE KEY)-----\r?\n'
                             r'[A-Za-z0-9+/=\r\n]+-----END \1-----\s*', key, re.ASCII)):
        raise FieldError('key', message)
    try:
        private = load_pem_private_key(key.encode('ascii'), password=None)
        expected = chain[0].public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        actual = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise FieldError('key', message) from None
    if expected != actual:
        raise FieldError('key', 'This private key does not match the first certificate in the chain. Choose its matching key or correct the certificate chain.')


def contexts(cfg):
    try:
        cert = x509.load_pem_x509_certificate(cfg['cert'].encode())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        allowed = {cfg['host'], '*.' + cfg['host'].split('.', 1)[1]}
        if not allowed.intersection(s.lower() for s in names.get_values_for_type(x509.DNSName)):
            raise FieldError('cert', 'Choose a certificate covering the public DNS name.')
        now = datetime.now(timezone.utc)
        if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            raise FieldError('cert', 'Choose a currently valid gateway certificate.')
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        front.minimum_version = ssl.TLSVersion.TLSv1_2
        with tempfile.NamedTemporaryFile() as chain, tempfile.NamedTemporaryFile() as key:
            for f, field in [(chain, 'cert'), (key, 'key')]:
                f.write(cfg[field].encode())
                f.flush()
            front.load_cert_chain(chain.name, key.name, password=b'')
    except (ValueError, OSError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm) as exc:
        if isinstance(exc, Invalid):
            raise
        raise FieldError('cert', 'Check the PEM certificate chain and matching unencrypted private key.') from None
    try:
        trust = ssl.create_default_context(cadata=cfg['ca'] or None)
        trust.set_alpn_protocols(['http/1.1'])
    except (ValueError, OSError):
        raise FieldError('ca', 'Choose a PEM issuer certificate or leave the CA field empty.') from None
    return front, trust, cert.not_valid_after_utc


class WebService:
    def __init__(self, cfg, local):
        validate(cfg, local)
        self.cfg, self.local = cfg, local
        self.rules = web_rules(cfg.get('rules', []))
        self.sources = source_policy(cfg['sources']) if 'sources' in cfg else None
        self.protocol = cfg.get('protocol', 'https')
        self.front, self.trust, self.expiry = contexts(cfg) if self.protocol == 'https' else (None, None, None)
        self.origin = urlsplit(f"{self.protocol}://{cfg['host']}:{cfg['port']}")
        self.server = None
        self.accepting = False
        self.tasks = set()
        # Observations are per listener instance, not persisted. A new instance
        # invalidates a browser's baseline even if its counters have caught up.
        self.instance = secrets.token_hex(16)
        self.received = 0
        self.matches = self.blocked = self.delivered = self.errors = 0
        self.last = self.checked = self.checked_at = None
        self.check_error = ''
        self.checked_monotonic = None
        self.check_lock = asyncio.Lock()
        self.health_task = None
        self.problem = ''
        self.reasons = dict(method=0, size=0, rule=0, uninspected=0,
                            source_allow=0, source_reputation=0, source_country=0, unmapped=0)
        self.screened = self.screen_matches = self.screen_gaps = 0
        self.indicators = {name: 0 for name, _ in web_signatures.RULES}

    async def upstream(self, request, session=None):
        return await forward(request, self.origin, self.trust, address=self.cfg['address'],
                             authority=self.cfg['host'], session=session)

    async def check(self):
        async with self.check_lock:
            try:
                self.checked = await self.probe()
                self.check_error = ''
            except Invalid as exc:
                self.checked = None
                self.check_error = str(exc)
                self.stamp_check()
                raise
            self.stamp_check()

    def stamp_check(self):
        self.checked_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
        self.checked_monotonic = time.monotonic()

    def running(self):
        return bool(self.accepting and self.server and self.server.is_serving() and
                    (not self.expiry or datetime.now(timezone.utc) < self.expiry))

    def check_state(self):
        if self.checked_monotonic is None:
            return 'unknown'
        if time.monotonic() - self.checked_monotonic >= HEALTH_STALE:
            return 'stale'
        if self.check_error or self.checked is None:
            return 'failed'
        return 'responding' if 200 <= self.checked < 300 else 'review'

    async def background_check(self, slots, due):
        async with slots:
            # Recheck after waiting for a slot. Paused/stopped routes must
            # never initiate new probes, and a manual check takes precedence.
            if (not self.running() or self.check_lock.locked() or
                    (self.checked_monotonic is not None and time.monotonic() - self.checked_monotonic < due)):
                return
            try:
                await self.check()
            except Invalid:
                pass  # The failed result is already visible on the service.
            except Exception:
                # A failed background check must not present an old success.
                # Do not expose internal exception details to the dashboard.
                self.checked = None
                self.check_error = 'Automatic check unavailable. Choose Check server to retry.'
                self.stamp_check()

    async def probe(self):
        head = h11.Request(method=b'HEAD', target=self.cfg.get('probe_path', '/').encode('ascii'), headers=[(b'host', self.cfg['host'].encode())])
        try:
            response = await asyncio.wait_for(self.upstream(Message(head, b'')), 4)
            if response.head.status_code >= 500:
                raise FieldError('probe_path', f'Server returned HTTP {response.head.status_code}. Check the application, or choose its known safe health path and retry.')
        except ssl.SSLCertVerificationError:
            raise FieldError('ca', 'Server identity failed. Check the DNS name, expiry and issuing CA.') from None
        except ConnectionRefusedError:
            raise FieldError('port', f'Could not reach {self.protocol.upper()}. Connection refused. Check that the server is listening on this port.') from None
        except asyncio.TimeoutError:
            raise FieldError('port', f'Could not reach {self.protocol.upper()} within four seconds. Check routing, firewall rules and server response time.') from None
        except ssl.SSLError:
            raise FieldError('port', 'TLS handshake failed. Verify this is an HTTPS port and the server supports TLS 1.2 or newer.') from None
        except (Refused, h11.ProtocolError):
            raise FieldError('port', 'Invalid HTTP response. Verify the port, protocol and support for HTTP/1.1 HEAD requests.') from None
        except OSError:
            raise FieldError('port', f'Could not reach {self.protocol.upper()}. Check the private IP, port and firewall, then retry.') from None
        return response.head.status_code

    def select_identity(self, connection, name, initial):
        # Each handshake reads the latest committed context. Existing sessions
        # keep their original context and the listening socket stays bound.
        connection.context = self.front

    async def start(self):
        if self.cfg.get('paused'):
            raise Invalid('Resume the paused service explicitly.')
        options = {}
        if self.protocol == 'https':
            dispatcher = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            dispatcher.minimum_version = ssl.TLSVersion.TLSv1_2
            dispatcher.sni_callback = self.select_identity
            options = dict(ssl=dispatcher, ssl_handshake_timeout=5)
        try:
            self.server = await asyncio.start_server(self.handle, self.local, int(self.cfg['listen']),
                limit=MAX_HEADERS, start_serving=False, **options)
        except OSError:
            raise FieldError('listen', 'Listener unavailable. Free the gateway port or choose another one and retry.') from None

    async def stop(self):
        # A previously accepted TCP connection may complete TLS after close.
        # Do not admit those callbacks or let them reach the destination.
        self.accepting = False
        if self.server:
            self.server.close()
        tasks = list(self.tasks)
        if self.health_task:
            tasks.append(self.health_task)
        # Close the listener and cancel traffic and probes before the first
        # await, so probe cleanup cannot delay the interruption.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.health_task = None
        if self.server:
            await self.server.wait_closed()
            self.server = None

    async def exchange(self, reader, writer, index, session, identity):
        cfg = self.cfg
        try:
            async with asyncio.timeout(NEXT_REQUEST_TIMEOUT if index else None):
                conn, request = await read_request(reader, writer, cfg['host'], int(cfg['listen']), idle=bool(index))
        except asyncio.TimeoutError:
            if index:
                raise IdleClose from None
            raise
        if identity is not self.front or (self.expiry and datetime.now(timezone.utc) >= self.expiry):
            raise Refused(503)
        # Never discard buffered bytes and then interpret them as another request.
        persistent = (not conn.trailing_data[0] and
                      _tokens(request.head.headers, b'connection') == {b'keep-alive'})
        self.received += 1
        self.last = datetime.now(timezone.utc).isoformat(timespec='seconds')
        cfg = self.cfg
        methods = (b'GET', b'HEAD', b'POST') if cfg['profile'] == 'forms' else (b'GET', b'HEAD')
        method = request.head.method not in methods
        size = len(request.body) > 65536
        path = request.head.target.partition(b'?')[0]
        length = len(request.body)
        hits, missing, _ = self.rules.inspect(request.head.method, path, request.head.headers,
                                              length, length, request.body, None)
        source_match = False
        if self.sources:
            peer = writer.get_extra_info('peername')
            flags, gaps, _ = self.sources.evaluate(peer[0] if peer else None, ())
            for name, matched in flags.items():
                self.reasons[name] += int(matched)
            self.reasons['unmapped'] += int(bool(gaps))
            source_match = any(flags.values()) or bool(gaps)
        screen_hits = set()
        if cfg.get('screen') == web_signatures.PACK:
            screen_hits, gap = web_signatures.inspect(request)
            self.screened += 1
            self.screen_matches += int(bool(screen_hits))
            self.screen_gaps += int(gap)
            for name in screen_hits:
                self.indicators[name] += 1
        if method or size or hits or missing or source_match or screen_hits:
            self.reasons['rule'] += int(bool(hits))
            self.reasons['uninspected'] += int(bool(missing))
            self.reasons['method'] += int(method)
            self.reasons['size'] += int(size)
            self.matches += 1
            if cfg['mode'] == 'block':
                self.blocked += 1
                raise Refused(403)
        response = await self.upstream(request, session if persistent or index else None)
        again = send_response(writer, conn, response, reuse=persistent and index + 1 < SESSION_REQUESTS)
        self.delivered += 1
        self.problem = 'Server returned an error. Check the application.' if response.head.status_code >= 500 else ''

        return again

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        session = None
        try:
            if not self.accepting or len(self.tasks) >= 16 or (self.expiry and datetime.now(timezone.utc) >= self.expiry):
                raise Refused(503)
            self.tasks.add(task)
            session = OriginSession() if self.protocol == 'https' else None
            identity = self.front
            for index in range(SESSION_REQUESTS):
                if index and identity is not self.front:
                    break
                if not await asyncio.wait_for(self.exchange(reader, writer, index, session, identity), 12):
                    break
                # Bound slow clients without appending a second response on timeout.
                try:
                    await asyncio.wait_for(writer.drain(), 5)
                except (OSError, asyncio.TimeoutError):
                    break
        except IdleClose:
            pass
        except (Refused, h11.ProtocolError, OSError, asyncio.TimeoutError) as exc:
            status = exc.status if isinstance(exc, Refused) else (400 if isinstance(exc, h11.RemoteProtocolError) else 502)
            if status != 403:
                self.errors += 1
            if status >= 500:
                self.problem = 'Request failed. Check server connectivity, limits and certificates.'
            writer.write(f'HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
        finally:
            if session:
                session.close()
            writer.close()
            self.tasks.discard(task)

    def status(self):
        expired = self.expiry is not None and datetime.now(timezone.utc) >= self.expiry
        return dict({k: self.cfg[k] for k in FIELDS - {'cert', 'key', 'ca'}},
                    rules=[dict(id=rule_id(r), method=r['method'], path=r['route'], kind=r['kind'],
                                required=r.get('schema', {}).get('required', []))
                           for r in self.cfg.get('rules', [])],
                    running=self.running(),
                    sources=self.cfg.get('sources'),
                    screen=self.cfg.get('screen'),
                    screening=dict(requests=self.screened, matches=self.screen_matches,
                                   unavailable_bodies=self.screen_gaps, indicators=self.indicators.copy()),
                    protocol=self.protocol, origin_trust=origin_trust(self.cfg),
                    probe_path=self.cfg.get('probe_path', '/'),
                    expires=self.expiry.date().isoformat() if self.expiry else None,
                    instance=self.instance, received=self.received,
                    delivered=self.delivered, matches=self.matches, blocked=self.blocked, errors=self.errors,
                    last=self.last, checked=self.checked, reasons=self.reasons.copy(),
                    checked_at=self.checked_at, check_error=self.check_error,
                    check_state=self.check_state(),
                    problem='Gateway certificate expired. Replace the certificate.' if expired else self.problem)


class WebServices:
    def __init__(self, directory, address):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        self.db = sqlite3.connect(directory / 'routes.sqlite')
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.execute('CREATE TABLE IF NOT EXISTS routes (id TEXT PRIMARY KEY, config TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS renewals (id TEXT PRIMARY KEY, cert TEXT NOT NULL, secret TEXT NOT NULL)')
        self.renewal_status = {}
        self.watcher = None
        self.health_watcher = None
        self.health_slots = asyncio.Semaphore(HEALTH_CONCURRENCY)
        self.address = address
        self.routes = {}
        self.failed = {}
        self.paused = {}
        self.failed_http = set()
        self.pending = {}
        self.lock = asyncio.Lock()

    def paused_view(self, cfg):
        # Validate settings without opening sockets or requiring the certificate
        # to be current. Expired paused certificates can be replaced in the UI.
        validate(cfg, self.address)
        web_rules(cfg.get('rules', []))
        return dict({k: cfg[k] for k in ('host', 'address', 'port', 'listen', 'mode')},
                    protocol=cfg.get('protocol', 'https'), origin_trust=origin_trust(cfg),
                    probe_path=cfg.get('probe_path', '/'),
                    screen=cfg.get('screen'), problem='')

    async def resume(self, key, raw, *, check=False, unpause=False, monitoring=False):
        try:
            cfg = json.loads(raw)
            if unpause:
                if not isinstance(cfg, dict) or cfg.get('paused') is not True:
                    raise Invalid('Service is not paused.')
                cfg.pop('paused')
                if monitoring:
                    cfg['mode'] = 'monitor'
            route = WebService(cfg, self.address)
        except Invalid:
            raise
        except (ValueError, OSError, KeyError, TypeError, RecursionError):
            raise Invalid('Check the saved settings and certificate before starting the listener.') from None
        if check:
            await route.check()
        await route.start()
        try:
            if unpause:
                with self.db:
                    changed = self.db.execute('UPDATE routes SET config=? WHERE id=? AND config=?',
                                              (json.dumps(cfg), key, raw))
                    if changed.rowcount != 1:
                        raise Invalid('Service changed. Refresh before resuming.')
                    await route.server.start_serving()
            else:
                await route.server.start_serving()
        except BaseException:
            await route.stop()
            raise
        route.accepting = True
        self.routes[key] = route
        self.failed.pop(key, None)
        self.failed_http.discard(key)
        self.paused.pop(key, None)

    async def process_renewals(self, *, startup=False):
        async with self.lock:
            rows = self.db.execute('SELECT id,cert,secret FROM renewals LIMIT 16').fetchall()
            for key, cert, secret in rows:
                try:
                    self.replace_certificate(key, dict(id=key, cert=cert, key=secret),
                                             renewal=True, startup=startup)
                except (Invalid, ValueError, TypeError, KeyError, OSError):
                    # An invalid issuer delivery must not prevent startup or
                    # replace the current identity. Never log PEM data.
                    self.renewal_status[key] = 'Renewal rejected. Check the issuer output and submit a new pair.'
                    with self.db:
                        self.db.execute('DELETE FROM renewals WHERE id=?', (key,))
                else:
                    self.renewal_status[key] = 'Renewal applied. Verify the certificate with a fresh connection.'

    async def watch_renewals(self, interval=60):
        while True:
            await asyncio.sleep(interval)
            try:
                await self.process_renewals()
            except sqlite3.Error:
                # A failed transaction leaves the delivery queued for retry.
                continue

    async def check_health(self, due=HEALTH_INTERVAL):
        """Bounded, direct destination checks with no route-edit lock or client counts."""
        now = time.monotonic()
        scheduled = []
        for route in tuple(self.routes.values()):
            if (not route.running() or route.health_task or route.check_lock.locked() or
                    (route.checked_monotonic is not None and now - route.checked_monotonic < due)):
                continue
            task = asyncio.create_task(route.background_check(self.health_slots, due))
            route.health_task = task
            scheduled.append((route, task))
        try:
            if scheduled:
                await asyncio.gather(*(task for _, task in scheduled), return_exceptions=True)
        finally:
            for route, task in scheduled:
                if route.health_task is task:
                    route.health_task = None

    async def watch_health(self, interval=10):
        while True:
            await self.check_health()
            await asyncio.sleep(interval)

    async def restore(self):
        await self.process_renewals(startup=True)
        for key, raw in self.db.execute('SELECT id,config FROM routes'):
            if key in self.routes or key in self.paused:
                continue
            try:
                cfg = json.loads(raw)
                if isinstance(cfg, dict) and cfg.get('paused') is True:
                    self.paused[key] = self.paused_view(cfg)
                    self.failed.pop(key, None)
                    self.failed_http.discard(key)
                    continue
                await self.resume(key, raw)
            except (ValueError, OSError, TypeError, RecursionError) as exc:
                problem = str(exc) if isinstance(exc, Invalid) else 'Check the gateway port.'
                try:
                    cfg = json.loads(raw)
                    validate(cfg, self.address)
                    if cfg.get('protocol') == 'http':
                        self.failed_http.add(key)
                    problem = f"{cfg['host']} · {cfg['mode']} · {self.address}:{cfg['listen']} → {cfg['address']}:{cfg['port']}. {problem}"
                except (ValueError, TypeError, RecursionError):
                    pass
                self.failed[key] = problem

    def snapshot(self):
        return dict(address=self.address, as_of=datetime.now(timezone.utc).isoformat(timespec='seconds'),
                    routes=[dict(id=k, **r.status()) for k, r in self.routes.items()],
                    failed=self.failed.copy(), failed_http=sorted(self.failed_http),
                    paused={k: r.copy() for k, r in self.paused.items()},
                    renewals=self.renewal_status.copy())

    def requires_screen(self):
        return self.requires_setting('screen')

    def requires_pause(self):
        return self.requires_setting('paused')

    def requires_probe_path(self):
        return self.requires_setting('probe_path')

    def requires_setting(self, setting):
        # Include stopped routes and fail conservatively on damaged settings.
        try:
            for raw, in self.db.execute('SELECT config FROM routes'):
                cfg = json.loads(raw)
                if not isinstance(cfg, dict) or setting in cfg:
                    return True
            return False
        except (sqlite3.Error, ValueError, TypeError, RecursionError):
            return True

    async def action(self, command, obj, *, staged=None):
        if type(obj) is not dict:
            raise Invalid('Review the service settings.')
        if command == 'status' and not obj:
            return self.snapshot()
        async with self.lock:
            if staged and command in ('test', 'apply', 'screen', 'add-rule', 'sources', 'pause', 'resume', 'destination', 'listener-port') and staged():
                raise Invalid('A software change is staged. Verify the next running build before changing services or rules.')
            try:
                return await self.change(command, obj)
            except sqlite3.Error:
                raise Invalid('Could not save the change. Check service storage, then refresh.') from None

    def replace_certificate(self, key, obj, *, renewal=False, startup=False):
        if type(key) is not str or set(obj) != {'id', 'cert', 'key'}:
            raise Invalid('Choose a PEM chain and matching private key, each up to 20 KB.')
        route = self.routes.get(key)
        if not startup and not route and key not in self.failed and key not in self.paused:
            raise Invalid('Service unavailable. Refresh and try again.')
        row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
        if not row:
            raise Invalid('Service unavailable. Refresh and try again.')
        try:
            cfg = json.loads(row[0])
            validate(cfg, self.address)
        except (ValueError, TypeError, RecursionError):
            raise Invalid('Check the saved service settings before replacing the certificate.') from None
        if cfg.get('protocol') == 'http':
            raise Invalid('HTTP services cannot use certificate files.')
        validate_identity_upload(obj['cert'], obj['key'])
        if renewal:
            previous = x509.load_pem_x509_certificate(cfg['cert'].encode()).not_valid_after_utc
        cfg.update(cert=obj['cert'], key=obj['key'])
        web_rules(cfg.get('rules', []))
        front, _, expiry = contexts(cfg)
        if renewal and expiry <= previous:
            raise Invalid('Renewal must extend the current validity period.')
        # Commit first. The event loop cannot run another handshake between
        # this transaction and the synchronous context switch.
        with self.db:
            changed = self.db.execute('UPDATE routes SET config=? WHERE id=? AND config=?',
                                      (json.dumps(cfg), key, row[0]))
            if changed.rowcount != 1:
                raise Invalid('Service changed. Refresh before replacing its certificate.')
            self.db.execute('DELETE FROM renewals WHERE id=?', (key,))
        self.renewal_status.pop(key, None)
        if route:
            route.cfg, route.front, route.expiry = cfg, front, expiry
        elif key in self.paused:
            self.paused[key] = self.paused_view(cfg)
        elif not startup:
            self.failed[key] = f"{cfg['host']} · Certificate saved. Choose Retry start to check the server and reopen the listener."

    async def change(self, command, obj):
        key = obj.get('id')
        if command == 'replace':
            self.replace_certificate(key, obj)
            return self.snapshot()
        if command == 'listener-port':
            if (type(key) is not str or key not in self.paused or
                    set(obj) != {'id', 'listen'} or type(obj['listen']) is not str):
                raise Invalid('Pause the service before changing its gateway port.')
            row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
            if not row:
                raise Invalid('Refresh services and try again.')
            try:
                cfg = json.loads(row[0])
                validate(cfg, self.address)
                if cfg.get('paused') is not True:
                    raise Invalid('Pause the service before changing its gateway port.')
            except (ValueError, TypeError, RecursionError):
                raise Invalid('Check the saved service settings before changing the gateway port.') from None
            cfg['listen'] = obj['listen']
            view = self.paused_view(cfg)
            self.check_saved_port(cfg, exclude=key)
            self.check_bind(cfg)
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=? AND config=?',
                                          (json.dumps(cfg), key, row[0]))
                if changed.rowcount != 1:
                    raise Invalid('Service changed. Refresh before saving the gateway port.')
            self.paused[key] = view
            return self.snapshot()
        if command == 'destination':
            base = {'id', 'address', 'port'}
            if (type(key) is not str or key not in self.paused or
                    set(obj) not in (base, base | {'trust', 'ca'}, base | {'probe_path'},
                                     base | {'trust', 'ca', 'probe_path'}) or
                    any(type(obj[k]) is not str for k in obj)):
                raise Invalid('Pause the service before changing its destination.')
            row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
            if not row:
                raise Invalid('Refresh services and try again.')
            try:
                cfg = json.loads(row[0])
                validate(cfg, self.address)
                if cfg.get('paused') is not True:
                    raise Invalid('Pause the service before changing its destination.')
            except (ValueError, TypeError, RecursionError):
                raise Invalid('Check the saved service settings before changing the destination.') from None
            # Reuse the public name, protocol, gateway identity and policies.
            # Changing origin trust is explicit, HTTPS-only, and checked
            # before committing. There is no unverified or plaintext fallback.
            if 'trust' in obj:
                if cfg.get('protocol', 'https') != 'https':
                    raise FieldError('ca', 'HTTP services do not use certificate authorities.')
                if obj['trust'] == 'replace':
                    cfg['ca'] = replacement_issuer(obj['ca'])
                elif obj['trust'] == 'system' and not obj['ca']:
                    cfg['ca'] = ''
                elif obj['trust'] != 'keep' or obj['ca']:
                    raise FieldError('ca', 'Choose how to verify the destination certificate.')
            cfg.update(address=obj['address'], port=obj['port'])
            if 'probe_path' in obj:
                if obj['probe_path'] == '/':
                    cfg.pop('probe_path', None)
                else:
                    cfg['probe_path'] = obj['probe_path']
            candidate = WebService(cfg, self.address)
            await candidate.check()
            view = self.paused_view(cfg)
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=? AND config=?',
                                          (json.dumps(cfg), key, row[0]))
                if changed.rowcount != 1:
                    raise Invalid('Service changed. Refresh before saving the destination.')
            view.update(destination_status=candidate.checked, destination_checked=candidate.checked_at)
            self.paused[key] = view
            return self.snapshot()
        if command == 'screen':
            if (type(key) is not str or key not in self.routes or set(obj) != {'id', 'enabled'}
                    or type(obj['enabled']) is not bool):
                raise Invalid('Refresh services and choose whether to enable the indicator pack.')
            route = self.routes[key]
            if route.cfg['mode'] != 'monitor':
                raise Invalid('Switch to monitoring before editing request indicators.')
            updated = dict(route.cfg)
            if obj['enabled']:
                updated['screen'] = web_signatures.PACK
            else:
                updated.pop('screen', None)
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=?', (json.dumps(updated), key))
                if changed.rowcount != 1:
                    raise Invalid('Refresh services and try again.')
            route.cfg = updated
            return self.snapshot()
        if command == 'sources':
            if type(key) is not str or key not in self.routes or set(obj) != {'id', 'sources'}:
                raise Invalid('Refresh services and try again.')
            route = self.routes[key]
            if route.cfg['mode'] != 'monitor':
                raise Invalid('Switch to monitoring before editing source controls.')
            settings = obj['sources']
            compiled = source_policy(settings)
            updated = dict(route.cfg)
            if any(settings.values()):
                updated['sources'] = settings
            else:
                updated.pop('sources', None)
                compiled = None
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=?', (json.dumps(updated), key))
                if changed.rowcount != 1:
                    raise Invalid('Refresh services and try again.')
            route.cfg, route.sources = updated, compiled
            return self.snapshot()
        if command in ('add-rule', 'remove-rule'):
            if type(key) is not str or key not in self.routes:
                raise Invalid('Refresh services and try again.')
            route = self.routes[key]
            if route.cfg['mode'] != 'monitor':
                raise Invalid('Switch to monitoring before editing rules.')
            rules = list(route.cfg.get('rules', []))
            if command == 'remove-rule':
                if set(obj) != {'id', 'rule'} or type(obj['rule']) is not str or obj['rule'] not in route.rules.labels:
                    raise Invalid('Refresh the rule list before removing a rule.')
                rules = [r for r in rules if rule_id(r) != obj['rule']]
            else:
                if (set(obj) != {'id', 'path', 'method', 'kind', 'field'} or
                        any(type(v) is not str for v in obj.values())):
                    raise Invalid('Review the rule fields.')
                rule = dict(kind=obj['kind'], route=obj['path'], method=obj['method'])
                if obj['kind'] == 'json':
                    if route.cfg['profile'] != 'forms':
                        raise Invalid('JSON inspection requires the Forms profile to allow POST.')
                    field = obj['field']
                    rule['schema'] = dict(type='object', required=[field], additionalProperties=True,
                                          properties={field: dict(type='string')})
                elif obj['field']:
                    raise Invalid('Only JSON rules take a required field.')
                rules.append(rule)
            compiled = web_rules(rules)
            updated = dict(route.cfg)
            if rules:
                updated['rules'] = rules
            else:
                updated.pop('rules', None)
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=?', (json.dumps(updated), key))
                if changed.rowcount != 1:
                    raise Invalid('Refresh services and try again.')
            route.cfg, route.rules = updated, compiled
            return self.snapshot()
        if command == 'test':
            if 'rules' in obj or 'sources' in obj or 'paused' in obj:
                raise Invalid('Add rules and source controls after saving the listener. Pause a saved service separately.')
            # A delayed callback cannot extend a review's lifetime or occupy
            # a slot indefinitely. Use monotonic time, not wall-clock time.
            now = time.monotonic()
            for ticket, (_, deadline) in tuple(self.pending.items()):
                if deadline <= now:
                    self.pending.pop(ticket, None)
            if len(self.pending) >= 8 or len(self.routes) + len(self.failed) + len(self.paused) >= 16:
                raise Invalid('Service or review limit reached. Cancel an unused review or wait two minutes.')
            validate(obj, self.address)
            if obj.get('probe_path') == '/':
                obj = dict(obj)
                obj.pop('probe_path')
            if obj.get('protocol', 'https') == 'https':
                validate_identity_upload(obj['cert'], obj['key'])
                if obj['ca']:
                    obj = dict(obj, ca=replacement_issuer(obj['ca']))
            route = WebService(obj, self.address)
            self.check_saved_port(route.cfg)
            self.check_bind(route.cfg)
            await route.check()
            ticket = secrets.token_hex(24)
            self.pending[ticket] = (route, time.monotonic() + REVIEW_TTL)
            asyncio.get_running_loop().call_later(REVIEW_TTL, self.pending.pop, ticket, None)
            return dict(ticket=ticket, review=route.status())
        # Only a paused route may be resumed with an explicit monitoring
        # override. The existing id-only action keeps the saved policy mode.
        monitoring = command == 'resume' and set(obj) == {'id', 'mode'} and obj['mode'] == 'monitor'
        if type(key) is not str or (set(obj) != {'id'} and not monitoring):
            raise Invalid('Refresh services and try again.')
        if command == 'cancel':
            if not re.fullmatch('[0-9a-f]{48}', key):
                raise Invalid('Check the review and try again.')
            # Safe to retry if the acknowledgement was lost or the review
            # already expired. A cancellation must never change a saved route.
            self.pending.pop(key, None)
            return dict(cancelled=True)
        if command == 'apply':
            review = self.pending.pop(key, None)
            if (not review or review[1] <= time.monotonic() or
                    len(self.routes) + len(self.failed) + len(self.paused) >= 16):
                raise Invalid('Review expired or service limit reached. Check the connection again.')
            route, _ = review
            self.check_saved_port(route.cfg)
            await route.check()
            await route.start()
            key = secrets.token_hex(12)
            try:
                with self.db:
                    self.db.execute('INSERT INTO routes VALUES (?,?)', (key, json.dumps(route.cfg)))
                    await route.server.start_serving()
                route.accepting = True
                self.routes[key] = route
            except BaseException:
                await route.stop()
                raise
        elif command == 'pause' and (key in self.routes or key in self.failed):
            row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
            if not row:
                raise Invalid('Refresh services and try again.')
            try:
                cfg = json.loads(row[0])
                cfg['paused'] = True
                view = self.paused_view(cfg)
            except (ValueError, TypeError, RecursionError):
                raise Invalid('Check the saved settings before pausing this service.') from None
            # Persist the intended inactive state before closing the listener.
            # A crash or restart cannot reopen a successfully paused route.
            with self.db:
                changed = self.db.execute('UPDATE routes SET config=? WHERE id=? AND config=?',
                                          (json.dumps(cfg), key, row[0]))
                if changed.rowcount != 1:
                    raise Invalid('Service changed. Refresh before pausing.')
            self.paused[key] = view
            self.failed.pop(key, None)
            self.failed_http.discard(key)
            if key in self.routes:
                route = self.routes.pop(key)
                await route.stop()
        elif command == 'resume' and key in self.paused:
            row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
            if not row:
                raise Invalid('Refresh services and try again.')
            try:
                await self.resume(key, row[0], check=True, unpause=True, monitoring=monitoring)
            except (Invalid, OSError) as exc:
                problem = str(exc) if isinstance(exc, Invalid) else 'Check the gateway port and retry.'
                self.paused[key]['problem'] = problem
                raise Invalid(problem) from None
            except sqlite3.Error:
                self.paused[key]['problem'] = 'Could not save the resume. Check service storage and retry.'
                raise
        elif command == 'remove' and (key in self.routes or key in self.failed or key in self.paused):
            with self.db:
                self.db.execute('DELETE FROM routes WHERE id=?', (key,))
                self.db.execute('DELETE FROM renewals WHERE id=?', (key,))
            self.renewal_status.pop(key, None)
            if key in self.routes:
                await self.routes.pop(key).stop()
            self.failed.pop(key, None)
            self.failed_http.discard(key)
            self.paused.pop(key, None)
        elif command == 'retry' and key in self.failed:
            row = self.db.execute('SELECT config FROM routes WHERE id=?', (key,)).fetchone()
            if not row:
                raise Invalid('Refresh services and try again.')
            try:
                await self.resume(key, row[0], check=True)
            except OSError:
                raise Invalid('Could not restart. Check the gateway port and retry.') from None
        elif command == 'check' and key in self.routes:
            await self.routes[key].check()
        elif command in ('block', 'monitor') and key in self.routes:
            route = self.routes[key]
            updated = dict(route.cfg, mode=command)
            with self.db:
                self.db.execute('UPDATE routes SET config=? WHERE id=?', (json.dumps(updated), key))
            route.cfg = updated
        else:
            raise Invalid('Service unavailable. Refresh and try again.')
        return self.snapshot()

    def check_bind(self, cfg):
        # Match the Linux listener's bind behavior, but never listen or
        # accept connections. Another process can occupy the port later.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((self.address, int(cfg['listen'])))
        except OSError:
            raise FieldError('listen', 'Gateway port unavailable. Choose a free port and retry.') from None

    def check_saved_port(self, cfg, *, exclude=None):
        # Failed and paused routes retain their reservations. Never let a
        # new service silently take a recoverable route's saved port.
        for key, raw in self.db.execute('SELECT id,config FROM routes'):
            if key == exclude:
                continue
            try:
                saved = json.loads(raw)
            except (ValueError, TypeError, RecursionError):
                continue
            if isinstance(saved, dict) and saved.get('listen') == cfg['listen']:
                state = 'paused' if key in self.paused else 'saved'
                raise FieldError('listen', f'This gateway port is reserved by a {state} service. Choose another port.')

    async def close(self):
        if self.health_watcher:
            self.health_watcher.cancel()
            await asyncio.gather(self.health_watcher, return_exceptions=True)
            self.health_watcher = None
        if self.watcher:
            self.watcher.cancel()
            await asyncio.gather(self.watcher, return_exceptions=True)
            self.watcher = None
        for route in self.routes.values():
            await route.stop()
        self.pending.clear()
        self.db.close()
