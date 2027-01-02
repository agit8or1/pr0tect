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

from . import RELEASES, client_report, offline, sizing, templates
from .custom import MAX_RULES, rule_id
from .access import Login, totp
from .advisories import refresh
from .exposure import review as exposure_review
from .compatibility import compare
from .certificates import LabTLS, PEM
from .identity import assets, describe, health, track
from .honeypot import Honeypot
from .monitor import Monitor
from .onboarding import DemoServices
from .simulation import compare as compare_methods
from .review import CASES, DEFAULT, MAX_REVISIONS, MIX, candidate, options_for
from .lab import HOST, ORIGIN, rehearsal, request
from .profile import Invalid, _shape, _unique
from .store import initialize, stamp, utcnow
from .trace import examples as rule_examples
from .transport import Refused, values
from .response import LocalHTTP, ResponseApp

ASSETS = Path(__file__).with_name('ui')


def document(snapshot, token=''):
    """The downloadable variant carries the same UI and a redacted trace, with no network access."""
    template = (ASSETS / 'index.html').read_text(encoding='utf-8')
    nonce = secrets.token_hex(18)
    data = json.dumps(dict(snapshot, releases=RELEASES, token=token, machine=sizing.hardware() if token else None), separators=(',', ':')).replace('<', r'\u003c')
    return (template.replace('@@CSS@@', (ASSETS / 'dashboard.css').read_text(encoding='utf-8'))
            .replace('@@SIZING_CSS@@', sizing.asset('sizing.css'))
            .replace('@@JS@@', (ASSETS / 'dashboard.js').read_text(encoding='utf-8'))
            .replace('/*@@SIZING@@*/', sizing.asset('sizing.js'))
            .replace('/*@@CUSTOMER@@*/', (ASSETS / 'customer.js').read_text(encoding='utf-8'))
            .replace('/*@@WIZARD@@*/', (ASSETS / 'wizard.js').read_text(encoding='utf-8'))
            .replace('/*@@CUSTOM@@*/', (ASSETS / 'custom.js').read_text(encoding='utf-8'))
            .replace('/*@@REVIEW@@*/', (ASSETS / 'review.js').read_text(encoding='utf-8'))
            .replace('@@VIEWS@@', (ASSETS / 'views.css').read_text(encoding='utf-8')
                     + (ASSETS.parent / 'client_report.css').read_text(encoding='utf-8'))
            .replace('@@NONCE@@', nonce).replace('@@CONNECT@@', "'self'" if token else "'none'")
            .replace('@@DATA@@', data)).encode()


class Dashboard(LocalHTTP):
    def __init__(self, gateway, *, disposable=False):
        super().__init__()
        self.gateway = gateway
        self.services = DemoServices(gateway) if disposable else None
        self.token = secrets.token_urlsafe(32)
        self.runs = deque(maxlen=24)
        self.number = 0
        self.running = asyncio.Lock()
        self.response = ResponseApp(gateway.traffic, demo=self.token if disposable else None)
        initial = gateway.inventory.show('portal', policy=True)
        self.base = initial['policy']
        self.options = options_for(self.base)
        self.pending_rule = None
        self.mask = DEFAULT
        self.history = [dict(revision=initial['revision'], mask=DEFAULT, at=initial['saved_at'],
                             custom=len(self.base.get('custom_rules', [])))]
        self.workflows = None
        self.intel = None
        self.updates = None
        self.software = None
        self.restart_service = None
        self.restart_pending = False
        self.web = None
        self.service_plan = None
        self.community = None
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
            elif target in (b'/api/decoy/sample', b'/api/decoy/compare') and self.decoy.server:
                compare_case = target.endswith(b'/compare')
                if compare_case and not self.community:
                    raise Refused(404)
                for _ in range(10 if compare_case else 1):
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
        review = None
        if self.community:
            desk, day, checksum = self.community
            review = desk.review(day, checksum, self.decoy.evidence, pending_drops=self.decoy.dropped)
        return dict(active=bool(self.decoy.server), dropped=self.decoy.dropped, community=review,
                    **self.decoy.evidence.summary())

    async def check_workflows(self):
        if self.running.locked() or self.gateway.traffic.holds:
            raise Refused(409)
        async with self.running:
            self.workflows = await compare(self.gateway, self.gateway.tls.public_root)

    def apply(self, revision, run_number, mask, fingerprint):
        # Synchronous through save + switch. No request batch may straddle revisions.
        if (self.running.locked() or self.gateway.traffic.holds or self.gateway.monitor.revision != revision
                or run_number != self.number or mask == self.mask
                or len(self.history) >= MAX_REVISIONS):
            raise Refused(409)
        policy = candidate(self.base, mask)
        if not hmac.compare_digest(self.options[mask]['digest'].encode(), fingerprint):
            raise Refused(409)
        engine = Monitor(dict(policy=policy, revision=revision + 1))
        saved = self.gateway.inventory.save_policy(json.dumps(policy).encode(), revision,
                                                   'Reviewed lab settings after run ' + str(run_number))
        self.pending_rule = None
        self.gateway.monitor = engine
        self.mask = mask
        self.history.append(dict(revision=saved['revision'], mask=mask, at=saved['saved_at'],
                                 after=run_number, custom=len(self.base.get('custom_rules', []))))

    def custom_rule(self, command, raw):
        """Review one immutable candidate against the lab cases, then commit it once."""
        if len(raw) > 8192:
            raise Refused(413)
        try:
            payload = json.loads(raw.decode(), object_pairs_hook=_unique)
            if command == 'confirm':
                _shape(payload, {'ticket'})
                ticket, self.pending_rule = self.pending_rule, None
                if (not ticket or not isinstance(payload['ticket'], str)
                        or not hmac.compare_digest(ticket['token'], payload['ticket'].encode())
                        or ticket['until'] <= time.monotonic()):
                    raise Refused(409)
                payload = ticket['change']
            _shape(payload, {'revision', 'run', 'remove', 'add'})
            revision, number = payload['revision'], payload['run']
            if (type(revision) is not int or type(number) is not int
                    or self.gateway.monitor.revision != revision or self.number != number
                    or self.running.locked() or self.gateway.traffic.holds
                    or len(self.history) >= MAX_REVISIONS):
                raise Refused(409)
            old = self.base.get('custom_rules', [])
            rules = [r for r in old if rule_id(r) != payload['remove']]
            if payload['remove'] is not None and len(rules) == len(old):
                raise Refused(409)
            if payload['add'] is not None:
                rules.append(payload['add'])
            if rules == old or (payload['remove'] is not None and payload['add'] in old):
                raise Refused(409)
            base = dict(self.base, custom_rules=rules)
            policy = candidate(base, self.mask)
            if (payload['remove'] and payload['add'] and rule_id(payload['add']) == payload['remove']):
                raise Refused(409)
            options = options_for(base)
            reviewed = options[self.mask]
            if command == 'preview':
                target = payload['add'] or next(r for r in old if rule_id(r) == payload['remove'])
                tested = policy if payload['add'] else candidate(self.base, self.mask)
                samples = rule_examples(dict(policy=tested, revision=revision), target)
                token = secrets.token_urlsafe(32)
                self.pending_rule = dict(token=token.encode(), change=payload, until=time.monotonic()+90)
                return dict(samples=samples, ticket=token, digest=reviewed['digest'], before=self.options[self.mask]['cases'],
                            after=reviewed['cases'], add=rule_id(payload['add']) if payload['add'] else None,
                            remove=payload['remove'], count=len(rules))
            engine = Monitor(dict(policy=policy, revision=revision+1))
            saved = self.gateway.inventory.save_policy(json.dumps(policy).encode(), revision,
                                                        'Custom monitor rule review after run ' + str(number))
            self.gateway.monitor, self.options, self.base = engine, options, base
            self.history.append(dict(revision=saved['revision'], mask=self.mask, at=saved['saved_at'],
                                     after=number, custom=len(rules)))
            return self.snapshot()
        except (ValueError, RecursionError, TypeError):
            raise Refused(400) from None

    async def run(self, cases):
        if self.running.locked():
            raise Refused(409)
        async with self.running:
            results = []
            for name in cases:
                method, path, body, headers, expected, matches = CASES[name]
                if (self.mask != DEFAULT or self.base.get('custom_rules')) and expected == 200:
                    matches = self.options[self.mask]['cases'][name]['matches']
                before = time.perf_counter()
                status, _, returned = await asyncio.to_thread(
                    request, self.gateway.port, self.gateway.tls.public_root, method, path, body, headers)
                elapsed = round((time.perf_counter() - before) * 1000, 1)
                events = self.gateway.inventory.events('portal')['events']
                decision = next((e['metadata'] for e in events if e['kind'] == 'request'), None)
                paused = bool(decision and decision.get('pause_id') and expected == 200)
                if (not decision or decision['status'] != status or status != (503 if paused else expected)
                        or decision['matches'] != matches or (returned if paused else body and returned != body)
                        or decision['policy_revision'] != self.gateway.monitor.revision
                        or (status == 200 and decision['route'] != path)):
                    raise Invalid('Unexpected result in the fixed lab suite.')
                results.append(dict(case=name, finding=decision.get('finding'), paused=paused,
                                    ms=elapsed, status=status, matches=decision['matches'],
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

    def software_status(self):
        return dict(self.software.status(), ui_restart=bool(self.restart_service and self.authorization),
                    restart_pending=self.restart_pending)

    def schedule_restart(self):
        # Allow the control response to leave before the normal shutdown path
        # drains listeners. systemd's existing Restart=always starts the trial.
        if not self.restart_pending:
            asyncio.get_running_loop().call_later(2, self.restart_service)
            self.restart_pending = True

    def snapshot(self):
        cert = self.gateway.tls.status()
        policy = self.gateway.inventory.show('portal', self.gateway.monitor.revision, policy=True)
        allowed = ['GET', 'HEAD', 'POST'] if self.mask & 1 else ['GET', 'HEAD']
        impact = compare_methods(self.gateway.inventory, policy, self.gateway.revision, '/preview', allowed)
        custom = [dict(id=rule_id(r), rule=r) for r in self.base.get('custom_rules', [])]
        return dict(web=self.web.snapshot() if self.web else None, managed=bool(self.service_plan), software=self.software_status() if self.software else None,
                    services=self.services.snapshot() if self.services else None,
                    signedFeeds=offline.status(self.gateway.inventory),
                    profileRevision=self.gateway.revision, custom=custom, customLimit=MAX_RULES, controls=self.gateway.traffic.counts(), runs=list(self.runs), host=HOST, origin=ORIGIN, tenant='Atlas', methodImpact=impact,
                    revision=policy['revision'], routes=policy['policy']['routes'],
                    ruleset=self.gateway.monitor.rules['version'], expires=cert['expires'],
                    fingerprint=cert['sha256'], version=2, options=self.options, mask=self.mask,
                    history=self.history, workflows=self.workflows, maxRevisions=MAX_REVISIONS,
                    certificates=self.identities(), intel=self.intel, decoy=self.decoy_status())

    async def route(self, message):
        head = message.head
        if head.target == b'/response' or head.target.startswith(b'/api/response/'):
            return await self.response.route(message)
        custom = head.target in (b'/api/custom/preview', b'/api/custom/confirm')
        plan = head.target == b'/api/template-preview'
        wizard = self.services and head.target in (b'/api/service/mail',b'/api/service/dns',b'/api/service/test',b'/api/service/save',
            b'/api/service/dependencies',b'/api/service/maintenance',b'/api/service/check',b'/api/service/status',b'/api/service/schedule',
            b'/api/service/cancel',b'/api/service/start',b'/api/service/stop',b'/api/service/retest')
        web = self.web and self.authorization and head.target.startswith(b'/api/web/')
        if message.body and not (custom or plan or wizard or web):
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
        if web:
            if len(message.body) > 65536 or values(head.headers, b'content-type') != [b'application/json']:
                raise Refused(400)
            try:
                obj = json.loads(message.body.decode(), object_pairs_hook=_unique)
                result = await self.web.action(head.target[9:].decode(), obj,
                    staged=(lambda: self.software.next_launch()['state'] == 'staged') if self.software else None)
            except Invalid as error:
                result = dict(error=str(error), field=getattr(error, 'field', None))
                if head.target in (b'/api/web/check', b'/api/web/resume'):
                    result['status'] = self.web.snapshot()
            except (ValueError, RecursionError):
                raise Refused(400) from None
            return 'application/json', json.dumps(result).encode()
        if self.software and head.target in (b'/api/software/check', b'/api/software/previous',
                                             b'/api/software/install', b'/api/software/rollback', b'/api/software/restart'):
            code = values(head.headers, b'x-pr0tect-code')
            if len(code) > 1:
                raise Refused(400)
            operation = head.target.split(b'/')[-1].decode()
            browser = bool(self.restart_service and self.authorization)
            options = {}
            if browser:
                from .management import session_key
                key = session_key(head.headers)
                if key is None:
                    raise Refused(403)
                options['browser_session'] = key
            if browser and self.restart_pending:
                return 'application/json', json.dumps(dict(state='restarting', software=self.software_status())).encode()
            if operation == 'restart':
                if not browser or self.software.lock.locked() or self.software.next_launch()['state'] != 'staged':
                    raise Refused(409)
                self.schedule_restart()
                return 'application/json', json.dumps(dict(state='restarting', software=self.software_status())).encode()
            if self.web and operation in ('install', 'rollback'):
                # Hold the route edit lock across selection so the compatibility
                # check cannot race a saved policy change.
                async with self.web.lock:
                    result = await self.software.request(operation, code[0] if code else b'',
                                                         requires_screen=self.web.requires_screen(),
                                                         requires_pause=self.web.requires_pause(),
                                                         requires_probe_path=self.web.requires_probe_path(), **options)
            else:
                result = await self.software.request(operation, code[0] if code else b'', **options)
            if 'software' in result:
                result['software']['ui_restart'] = browser
                result['software']['restart_pending'] = self.restart_pending
            if browser and operation in ('install', 'rollback') and result.get('state') == 'restart' and result.get('revision'):
                self.schedule_restart()
                result['state'] = 'restarting'
                result['software'] = self.software_status()
            return 'application/json', json.dumps(result).encode()
        if self.updates and head.target in (b'/api/updates/preview', b'/api/updates/confirm', b'/api/updates/recovery'):
            if head.target.endswith(b'/preview'):
                result = self.updates.review()
            else:
                ticket = values(head.headers,b'x-pr0tect-review')
                if len(ticket) != 1:
                    raise Refused(400)
                self.updates.confirm(ticket[0], recovery=head.target.endswith(b'/recovery'))
                result = self.snapshot()
            return 'application/json', json.dumps(result).encode()
        if head.target == b'/api/client-report':
            report = dict(client_report.snapshot(self.gateway.inventory), lab=True)
            return 'application/json', json.dumps(dict(report=report, fragment=client_report.fragment(report),
                                                        html=client_report.document(report))).encode()
        if (custom or plan or wizard) and values(head.headers, b'content-type') != [b'application/json']:
            raise Refused(400)
        if wizard:
            if len(message.body)>4096:
                raise Refused(413)
            try:
                obj = json.loads(message.body.decode(),object_pairs_hook=_unique)
                command = head.target.split(b'/')[-1].decode()
                result = await self.services.action(command,obj)
                if self.service_plan and command in ('save','start','stop','schedule','dependencies','retest'):
                    from .service_state import save
                    try:
                        save(self.services, self.service_plan)
                    except OSError:
                        raise Invalid('Runtime changed but saving failed. Check service storage.') from None
            except Invalid as error:
                result = dict(error=str(error))
            except (ValueError,RecursionError):
                raise Refused(400) from None
            return 'application/json',json.dumps(result).encode()
        if plan:
            return 'application/json', json.dumps(templates.preview(self.gateway.inventory, message.body)).encode()
        if custom:
            result = self.custom_rule(head.target.rsplit(b'/', 1)[1].decode(), message.body)
            return 'application/json', json.dumps(result).encode()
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

    async def close(self):
        await super().close()
        if self.web:
            await self.web.close()
        if self.services:
            await self.services.close()
        await self.decoy.stop()
        if self.community:
            self.community[0].db.close()
            self.community = None


async def launch(state, inventory, args):
    async with rehearsal(state, inventory) as gateway:
        track(inventory, 'portal', 'lab-ca', 'tls', 'issuer', gateway.tls.public_root)
        dashboard = Dashboard(gateway, disposable=True)
        print('Checking the local HTTPS gateway with synthetic traffic…', flush=True)
        await dashboard.check_workflows()
        await dashboard.warmup()
        examples = ASSETS.parents[1] / 'examples'
        import sqlite3
        from .update_lab import UpdateLab, review_fixture
        dashboard.community = review_fixture(sqlite3.connect(':memory:'))
        dashboard.updates = UpdateLab(inventory, (examples / 'atlas-osv.json').read_bytes())
        refresh(inventory, 'atlas-catalog', 'kev', 'Fictional lab data', examples / 'atlas-kev.json')
        # Date the fictional EPSS sample at capture so the freshness rule also runs offline.
        estimate = state / 'atlas-epss.json'
        estimate.write_text(json.dumps(dict(status='OK', total=1, offset=0, data=[
            dict(cve='CVE-2099-0001', date=utcnow().date().isoformat(), epss='0.0532')
        ])), encoding='utf-8')
        refresh(inventory, 'atlas-likelihood', 'epss', 'Fictional lab data', estimate)
        dashboard.intel = exposure_review(inventory, 'portal', 'LAB-2099-1')
        if args.export:
            data = document(dashboard.snapshot())
            dashboard.community[0].db.close()
            with os.fdopen(os.open(args.export, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), 'wb') as output:
                output.write(data)
            return {'report': str(args.export.absolute())}
        from .software import accept_trial, installed
        dashboard.software = installed()
        if os.environ.get('PR0TECT_SYSTEMD') == '1':
            from .management import configure
            configure(dashboard, Path('/etc/pr0tect'))
            from .web_services import WebServices
            dashboard.web = WebServices(Path.home() / 'web-services', dashboard.address)
            await dashboard.web.restore()
            dashboard.web.watcher = asyncio.create_task(dashboard.web.watch_renewals())
            dashboard.web.health_watcher = asyncio.create_task(dashboard.web.watch_health())
            from .service_state import restore
            dashboard.service_plan = Path.home() / 'services.json'
            await restore(dashboard.services, dashboard.service_plan)
        url = await dashboard.start(args.port)
        accept_trial(dashboard.software, dashboard.server, dashboard.web)
        if dashboard.software:
            dashboard.software.record_start()
        if dashboard.service_plan:
            print(f'pr0tect service ready at {url}', flush=True)
        else:
            print(f'\n  pr0tect demo   {url}\n  Local session only. Press Ctrl+C to stop.\n', flush=True)
        stop = asyncio.Event()
        if os.environ.get('PR0TECT_SYSTEMD') == '1':
            dashboard.restart_service = stop.set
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
