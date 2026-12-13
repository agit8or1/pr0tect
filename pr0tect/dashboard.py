"""An interactive, disposable view of fixed scenarios on the real loopback gateway."""
import asyncio
import hmac
import json
import os
import re
import secrets
import signal
import tempfile
import time
import webbrowser
from collections import deque
from pathlib import Path

import h11

from . import sizing
from .access import Login, totp
from .advisories import refresh
from .exposure import review as exposure_review
from .compatibility import compare
from .certificates import LabTLS, PEM
from .identity import assets, describe, health, track
from .honeypot import Honeypot
from .monitor import Monitor
from .simulation import compare as compare_methods
from .review import CASES, DEFAULT, MAX_REVISIONS, MIX, candidate, options_for
from .lab import HOST, ORIGIN, rehearsal, request
from .profile import Invalid
from .store import initialize, stamp, utcnow
from .transport import MAX_HEADERS, Refused, read_request, values

ASSETS = Path(__file__).with_name('ui')
ADDRESS = '127.0.0.1'


def document(snapshot, token=''):
    """The downloadable variant carries the same UI and a redacted trace, with no network access."""
    template = (ASSETS / 'index.html').read_text(encoding='utf-8')
    nonce = secrets.token_hex(18)
    data = json.dumps(dict(snapshot, token=token, machine=sizing.hardware() if token else None), separators=(',', ':')).replace('<', r'\u003c')
    return (template.replace('@@CSS@@', (ASSETS / 'dashboard.css').read_text(encoding='utf-8'))
            .replace('@@SIZING_CSS@@', sizing.asset('sizing.css'))
            .replace('@@JS@@', (ASSETS / 'dashboard.js').read_text(encoding='utf-8'))
            .replace('/*@@SIZING@@*/', sizing.asset('sizing.js'))
            .replace('/*@@REVIEW@@*/', (ASSETS / 'review.js').read_text(encoding='utf-8'))
            .replace('@@VIEWS@@', (ASSETS / 'views.css').read_text(encoding='utf-8'))
            .replace('@@NONCE@@', nonce).replace('@@CONNECT@@', "'self'" if token else "'none'")
            .replace('@@DATA@@', data)).encode()


class Dashboard:
    def __init__(self, gateway):
        self.gateway = gateway
        self.token = secrets.token_urlsafe(32)
        self.runs = deque(maxlen=24)
        self.number = 0
        self.running = asyncio.Lock()
        self.connections = set()
        initial = gateway.inventory.show('portal', policy=True)
        self.base = initial['policy']
        self.options = options_for(self.base)
        self.mask = DEFAULT
        self.history = [dict(revision=initial['revision'], mask=DEFAULT, at=initial['saved_at'])]
        self.workflows = None
        self.intel = None
        # A different ALPN context keeps the decoy HTTP/1.1-only.
        decoy_tls = LabTLS(gateway.tls.folder.parent, gateway.inventory, 'portal')
        self.decoy = Honeypot(gateway.inventory, 'portal', decoy_tls)
        self.decoy_lock = asyncio.Lock()
        self.leaf_seen = (None, None)

    async def decoy_action(self, target):
        if self.decoy_lock.locked():
            raise Refused(409)
        async with self.decoy_lock:
            if target == b'/api/decoy/start' and not self.decoy.server:
                self.decoy.tls.refresh()
                await self.decoy.start()
            elif target == b'/api/decoy/stop':
                await self.decoy.stop()
            elif target == b'/api/decoy/sample' and self.decoy.server:
                status, _, body = await asyncio.to_thread(
                    request, self.decoy.port, self.gateway.tls.public_root, 'GET', '/lab-example')
                if status != 404 or body or self.decoy.dropped:
                    raise Refused(503)
            elif target == b'/api/decoy/export':
                return self.decoy.evidence.export()
            elif target not in (b'/api/decoy/start', b'/api/decoy/refresh', b'/api/decoy/sample'):
                raise Refused(404)
            elif target != b'/api/decoy/refresh':
                raise Refused(409)
            return self.decoy_status()

    def decoy_status(self):
        return dict(active=bool(self.decoy.server), dropped=self.decoy.dropped,
                    **self.decoy.evidence.summary())

    async def check_workflows(self):
        if self.running.locked():
            raise Refused(409)
        async with self.running:
            self.workflows = await compare(self.gateway, self.gateway.tls.public_root)

    def apply(self, revision, run_number, mask, fingerprint):
        # Synchronous through save + switch. No request batch may straddle revisions.
        if (self.running.locked() or self.gateway.monitor.revision != revision
                or run_number != self.number or mask == self.mask
                or len(self.history) >= MAX_REVISIONS):
            raise Refused(409)
        policy = candidate(self.base, mask)
        if not hmac.compare_digest(self.options[mask]['digest'].encode(), fingerprint):
            raise Refused(409)
        engine = Monitor(dict(policy=policy, revision=revision + 1))
        saved = self.gateway.inventory.save_policy(json.dumps(policy).encode(), revision,
                                                   'Reviewed lab settings after run ' + str(run_number))
        self.gateway.monitor = engine
        self.mask = mask
        self.history.append(dict(revision=saved['revision'], mask=mask, at=saved['saved_at'],
                                 after=run_number))

    async def run(self, cases):
        if self.running.locked():
            raise Refused(409)
        async with self.running:
            results = []
            for name in cases:
                method, path, body, headers, expected, matches = CASES[name]
                if self.mask != DEFAULT and expected == 200:
                    matches = self.options[self.mask]['cases'][name]['matches']
                before = time.perf_counter()
                status, _, returned = await asyncio.to_thread(
                    request, self.gateway.port, self.gateway.tls.public_root, method, path, body, headers)
                elapsed = round((time.perf_counter() - before) * 1000, 1)
                events = self.gateway.inventory.events('portal')['events']
                decision = next((e['metadata'] for e in events if e['kind'] == 'request'), None)
                if (not decision or decision['status'] != status or status != expected
                        or decision['matches'] != matches or (body and returned != body)
                        or decision['policy_revision'] != self.gateway.monitor.revision
                        or (status == 200 and decision['route'] != path)):
                    raise Invalid('Unexpected result in the fixed lab suite.')
                results.append(dict(case=name, ms=elapsed, status=status, matches=decision['matches'],
                                    revision=decision['policy_revision'], gaps=decision['gaps'],
                                    inspection=decision['inspection']))
            self.number += 1
            self.runs.append(dict(id=self.number, at=stamp(utcnow()), items=results))

    async def warmup(self):
        # Vary the number of requests in each batch. Every displayed decision comes from TLS.
        sizes = (7, 10, 13, 10, 9, 12, 15, 11, 8, 10, 13, 16)
        flags = ('host', 'method', 'media', 'large')
        for i, size in enumerate(sizes):
            special = [flags[(i + j) % len(flags)] for j in range((1, 2, 3, 1, 2)[i % 5])]
            if i == 3:
                special = ['medium']
            await self.run([('preview', 'publish')[j % 2] for j in range(size - len(special))] + special)

    def identities(self):
        gateway, now = self.gateway, utcnow()
        leaf = gateway.tls.active[0].public_bytes(PEM)
        if self.leaf_seen[0] != leaf:
            self.leaf_seen = leaf, stamp(now)
        current = dict(describe(leaf), service=gateway.service, label='Gateway', purpose='server',
                       protocol='https', port=gateway.port, deployment='serving',
                       verification='local identity', observed_at=self.leaf_seen[1])
        items = [health(current, now)]
        if gateway.verified_origin:
            der, at = gateway.verified_origin
            upstream = dict(describe(der), service=gateway.service, label='Origin', purpose='server',
                            protocol='https', port=gateway.origin.port or 443, deployment='upstream',
                            verification='verified handshake', observed_at=at)
            items.append(health(upstream, now))
        return sorted(items + assets(gateway.inventory), key=lambda x: x['expires'])

    def snapshot(self):
        cert = self.gateway.tls.status()
        policy = self.gateway.inventory.show('portal', self.gateway.monitor.revision, policy=True)
        allowed = ['GET', 'HEAD', 'POST'] if self.mask & 1 else ['GET', 'HEAD']
        impact = compare_methods(self.gateway.inventory, policy, self.gateway.revision, '/preview', allowed)
        return dict(runs=list(self.runs), host=HOST, origin=ORIGIN, tenant='Atlas', methodImpact=impact,
                    revision=policy['revision'], routes=policy['policy']['routes'],
                    ruleset=self.gateway.monitor.rules['version'], expires=cert['expires'],
                    fingerprint=cert['sha256'], version=2, options=self.options, mask=self.mask,
                    history=self.history, workflows=self.workflows, maxRevisions=MAX_REVISIONS,
                    certificates=self.identities(), intel=self.intel, decoy=self.decoy_status())

    async def respond(self, reader, writer):
        _, message = await asyncio.wait_for(read_request(reader, writer, ADDRESS, self.port), 4)
        head = message.head
        if message.body or values(head.headers, b'host') != [f'{ADDRESS}:{self.port}'.encode()]:
            raise Refused(400)
        if head.method == b'GET' and head.target == b'/':
            return 'text/html; charset=utf-8', document(self.snapshot(), self.token)
        if head.method == b'GET' and head.target == b'/api/state':
            return 'application/json', json.dumps(self.snapshot()).encode()
        if head.method != b'POST':
            raise Refused(404)
        auth = values(head.headers, b'x-pr0tect-session')
        if (values(head.headers, b'origin') != [self.url.encode()] or len(auth) != 1
                or not hmac.compare_digest(auth[0], self.token.encode())):
            raise Refused(403)
        if head.target.startswith(b'/api/decoy/'):
            return 'application/json', json.dumps(await self.decoy_action(head.target)).encode()
        actions = {f'/api/run/{name}'.encode(): [name] for name in CASES}
        actions[b'/api/run/mixed'] = MIX
        change = re.fullmatch(rb'/api/policy/([0-9]{1,3})/([0-9]{1,12})/([0-7])', head.target)
        if change:
            digest = values(head.headers, b'x-pr0tect-review')
            if len(digest) != 1:
                raise Refused(400)
            self.apply(*(int(value) for value in change.groups()), digest[0])
        elif head.target == b'/api/workflows':
            await self.check_workflows()
        elif head.target in actions:
            await self.run(actions[head.target])
        else:
            raise Refused(404)
        return 'application/json', json.dumps(self.snapshot()).encode()

    async def handle(self, reader, writer):
        if len(self.connections) >= 16:
            writer.close()
            return
        task = asyncio.current_task()
        self.connections.add(task)
        try:
            try:
                content_type, data = await self.respond(reader, writer)
                status = 200
            except Refused as error:
                status, content_type, data = error.status, 'text/plain', b'Request refused.'
            except (h11.ProtocolError, asyncio.TimeoutError, ValueError):
                status, content_type, data = 400, 'text/plain', b'Invalid lab request.'
            except Exception:
                status, content_type, data = 503, 'text/plain', b'Lab unavailable. Restart the demo.'
            writer.write((f'HTTP/1.1 {status} Response\r\nContent-Length: {len(data)}\r\n'
                          f'Content-Type: {content_type}\r\nCache-Control: no-store\r\n'
                          'X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n'
                          'Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n').encode() + data)
            await asyncio.wait_for(writer.drain(), 4)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.connections.discard(task)
            writer.close()

    async def start(self, port):
        if not 0 <= port <= 65535:
            raise Invalid('Choose a port between 0 and 65535.')
        try:
            self.server = await asyncio.start_server(self.handle, ADDRESS, port, limit=MAX_HEADERS)
        except OSError:
            raise Invalid('Dashboard port unavailable. Try --port 0 for a free local port.') from None
        self.port = self.server.sockets[0].getsockname()[1]
        self.url = f'http://{ADDRESS}:{self.port}'
        return self.url

    async def close(self):
        self.server.close()
        tasks = list(self.connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.decoy.stop()
        await self.server.wait_closed()


async def launch(state, inventory, args):
    async with rehearsal(state, inventory) as gateway:
        track(inventory, 'portal', 'lab-ca', 'tls', 'issuer', gateway.tls.public_root)
        dashboard = Dashboard(gateway)
        print('Checking the local HTTPS gateway with synthetic traffic…', flush=True)
        await dashboard.check_workflows()
        await dashboard.warmup()
        examples = ASSETS.parents[1] / 'examples'
        for source, kind in [('atlas-vendor', 'osv'), ('atlas-catalog', 'kev')]:
            refresh(inventory, source, kind, 'Fictional lab data', examples / f'atlas-{kind}.json')
        # Date the fictional EPSS sample at capture so the freshness rule also runs offline.
        estimate = state / 'atlas-epss.json'
        estimate.write_text(json.dumps(dict(status='OK', total=1, offset=0, data=[
            dict(cve='CVE-2099-0001', date=utcnow().date().isoformat(), epss='0.0532')
        ])), encoding='utf-8')
        refresh(inventory, 'atlas-likelihood', 'epss', 'Fictional lab data', estimate)
        dashboard.intel = exposure_review(inventory, 'portal', 'LAB-2099-1')
        if args.export:
            data = document(dashboard.snapshot())
            with os.fdopen(os.open(args.export, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), 'wb') as output:
                output.write(data)
            return {'report': str(args.export.absolute())}
        url = await dashboard.start(args.port)
        print(f'\n  pr0tect demo   {url}\n  Local session only. Press Ctrl+C to stop.\n', flush=True)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        try:
            if args.open:
                await asyncio.to_thread(webbrowser.open, url)
            await stop.wait()
        finally:
            await dashboard.close()
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(sig)
        return {'dashboard': 'stopped'}


def dashboard(args):
    with tempfile.TemporaryDirectory(prefix='pr0tect-') as folder:
        state = Path(folder) / 'state'
        seed = secrets.token_bytes(20)
        login = Login('atlas', 'demo', secrets.token_hex(24), totp(seed, int(time.time()) // 30))
        return initialize(state, 'atlas', login, seed,
                          on_enroll=lambda inventory: asyncio.run(launch(state, inventory, args)))
