"""Manage a single tenant and run the private HTTPS lab."""
import argparse
import json
import secrets
import shlex
import sqlite3
import time
import sys
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from . import __version__
from .profile import MAX_BYTES, Invalid
from .report import save_report
from .access import Login, prompt, totp
from .store import digest, initialize, open_inventory, stamp, utcnow


def demo():
    """Use the real write and read paths in a disposable workspace."""
    now = utcnow()
    base = json.loads((Path(__file__).resolve().parents[1] / 'examples/atlas.json')
                      .read_text(encoding='utf-8'))
    base['reviewed_on'] = now.date().isoformat()
    obs = base['observations'][0]
    obs['observed_at'] = stamp(now - timedelta(days=1))
    direct = dict(base['listeners'][1], via='direct', check='Owner verified direct lab access')
    profiles = [
        dict(base, listeners=[base['listeners'][0], direct],
             observations=[obs, dict(obs, source='config', build='demo-2')]),
        dict(base, service='orders', hostname='orders.atlas.example', product='Nginx',
             upstream='https://api.atlas.example', listeners=[
                 dict(base['listeners'][0], host='orders.atlas.example')],
             observations=[dict(obs, instance='api-01', product='Nginx',
                                observed_at=stamp(now - timedelta(days=10)))]),
        dict(tenant='atlas', service='preview', hostname='preview.atlas.example',
             product='Apache', listeners=[dict(scope='private', host='preview.atlas.example',
                                               port=443, via='unknown')]),
        dict(base, service='support', hostname='support.atlas.example',
             upstream='https://help.atlas.example', listeners=[
                 dict(base['listeners'][0], host='support.atlas.example')],
             observations=[dict(obs, instance='web-02')]),
    ]
    with TemporaryDirectory() as folder:
        state = Path(folder) / 'lab'
        # A one-use administrator for this disposable demo only.
        seed = secrets.token_bytes(20)
        password = secrets.token_hex(24)
        login = Login('atlas', 'demo', password, totp(seed, int(time.time()) // 30))

        def populate(inventory):
            for profile in profiles:
                data = json.dumps(profile).encode()
                inventory.apply(data, 0, 'Initial fictional lab review', approved=digest(data))
            snapshot = inventory.snapshot()
            for item in snapshot['services']:
                item['author'] = 'Lab operator'
            return snapshot

        return initialize(state, 'atlas', login, seed, on_enroll=populate)


def arguments(argv):
    parser = argparse.ArgumentParser(prog='python3 -m pr0tect', description=__doc__, allow_abbrev=False)
    parser.add_argument('--version', action='version', version=f'pr0tect {__version__}')
    parser.add_argument('--state', type=Path, default=Path('.pr0tect'),
                        help='private tenant directory (default: .pr0tect)')
    parser.add_argument('--as', dest='scope', metavar='TENANT/USER', help='operator identity')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('session', help='run commands in one five-minute login')
    commands.add_parser('init', help='enroll the first administrator in a new workspace')
    commands.add_parser('upgrade', help='enroll an administrator in a v1 workspace')
    for name in ('add-viewer', 'disable'):
        commands.add_parser(name).add_argument('name')
    commands.add_parser('inspect', help='review a snapshot before approval').add_argument('file', type=Path)
    for name in ('apply', 'policy-save'):
        save = commands.add_parser(name)
        save.add_argument('file', type=Path)
        save.add_argument('--expect', required=True, type=int, help='current revision, or 0 to create')
        save.add_argument('--reason', required=True)
        if name == 'apply':
            save.add_argument('--approve-sha256', required=True, help='digest returned by inspect')
    trace = commands.add_parser('policy-trace', help='simulate an offline request against a policy revision')
    trace.add_argument('service')
    trace.add_argument('sample', type=Path)
    trace.add_argument('--revision', type=int)
    commands.add_parser('list', help='list current services and review findings')
    for name in ('show', 'history', 'policy', 'policy-history', 'events', 'queue', 'run', 'result'):
        command = commands.add_parser(name)
        command.add_argument('service')
        if name in ('show', 'policy'):
            command.add_argument('--revision', type=int)
        if name == 'events':
            command.add_argument('--workers-only', action='store_true',
                                 help='show the last 100 worker exits and recoveries')
        if name in ('run', 'result'):
            command.add_argument('job')
    for name in ('baseline', 'baseline-preview', 'baseline-approve'):
        command = commands.add_parser(name)
        command.add_argument('service')
        if name != 'baseline':
            command.add_argument('--start', required=True)
            command.add_argument('--end', required=True)
        if name == 'baseline-approve':
            command.add_argument('--expect', required=True, type=int)
            command.add_argument('--approve-sha256', required=True)
            command.add_argument('--reason', required=True)
    for name in ('advisory-import', 'advisory-watch'):
        adapter = commands.add_parser(name, help='read a local advisory snapshot once or hourly')
        adapter.add_argument('source')
        adapter.add_argument('kind', choices=('kev', 'osv', 'epss'))
        adapter.add_argument('file', type=Path)
        adapter.add_argument('--terms', required=True)
    route = commands.add_parser('customer-route',help='preview a Customer 360 mapping for local plans')
    route.add_argument('service')
    route.add_argument('connection')
    route.add_argument('organization',type=int)
    route.add_argument('--approve')
    plan = commands.add_parser('customer-plan',help='show planned incident updates without sending')
    plan.add_argument('connection')
    plan.add_argument('--after',type=int,default=0)
    for action in ('bind','receive','status','revoke'):
        link = commands.add_parser('connect-' + action, help='offline signed event ' + action)
        link.add_argument('service' if action in ('bind','status') else 'connection')
        if action == 'bind':
            link.add_argument('config', type=Path)
        if action == 'receive':
            link.add_argument('headers', type=Path)
            link.add_argument('body', type=Path)
    net = commands.add_parser('m0nitor-report',help='compare health changes with offline network evidence')
    net.add_argument('service')
    net.add_argument('site')
    net.add_argument('probe',type=int)
    net.add_argument('file',type=Path)
    from .firewall import TARGETS,ACTIONS
    sweep = commands.add_parser('firewall-reconcile', help='recheck a page of offline firewall decisions')
    sweep.add_argument('service')
    sweep.add_argument('target', choices=TARGETS)
    sweep.add_argument('--after')
    for name in ('firewall-preview','firewall-review'):
        fw = commands.add_parser(name,help='simulate a firewall decision offline without device changes')
        fw.add_argument('service')
        fw.add_argument('target',choices=TARGETS)
        if name=='firewall-preview':
            fw.add_argument('address')
            fw.add_argument('--minutes',type=int,default=15)
        else:
            fw.add_argument('ref')
            fw.add_argument('action',choices=ACTIONS)
    remote = commands.add_parser('rem0te-check',help='check a signed offline Windows patch report')
    remote.add_argument('service')
    remote.add_argument('file',type=Path)
    remote.add_argument('--approver',required=True)
    remote.add_argument('--reporter',required=True)
    commands.add_parser('feed-status', help='show signed source trust, expiry and recall counters')
    sync = commands.add_parser('feed-sync', help='check an HTTPS recall list for a pinned source')
    sync.add_argument('source')
    sync.add_argument('--url', required=True)
    sync.add_argument('--watch', action='store_true', help='repeat in the foreground until interrupted')
    authority = commands.add_parser('feed-authority', help='pin or rotate a root-authorized feed issuer')
    authority.add_argument('source')
    authority.add_argument('kind', choices=('kev','osv','epss'))
    authority.add_argument('packet', type=Path)
    authority.add_argument('--root-key', required=True)
    for name in ('feed-preview','feed-import','feed-recall'):
        command = commands.add_parser(name)
        command.add_argument('source')
        command.add_argument('packet', type=Path)
        if name != 'feed-recall':
            command.add_argument('file', type=Path)
        if name == 'feed-import':
            command.add_argument('--approve-sha256',required=True)
    commands.add_parser('advisory-list', help='review feed age, status and grouped identifiers')
    revisions = commands.add_parser('advisory-history')
    revisions.add_argument('source')
    revisions.add_argument('--revision', type=int)
    exposure = commands.add_parser('advisory-review')
    exposure.add_argument('service')
    exposure.add_argument('identifier')
    exposure.add_argument('--start')
    exposure.add_argument('--end')
    exposure.add_argument('--require', action='append', default=[])
    exposure.add_argument('--save', action='store_true')
    snapshots = commands.add_parser('advisory-reviews', help='list or open a saved exposure review')
    snapshots.add_argument('service')
    snapshots.add_argument('--id')
    snapshots.add_argument('--output', type=Path)
    gap = commands.add_parser('advisory-gap', help='record a known interval of missing evidence')
    gap.add_argument('service')
    gap.add_argument('--start', required=True)
    gap.add_argument('--end', required=True)
    gap.add_argument('--reason', required=True)
    rule = commands.add_parser('rule-draft', help='prepare an offline method change from a saved review')
    rule.add_argument('service')
    rule.add_argument('review_id')
    rule.add_argument('route')
    rule.add_argument('--methods', nargs='+', required=True)
    rule.add_argument('--expires', required=True)
    preview = commands.add_parser('rule-preview', help='compare a candidate without changing policy')
    preview.add_argument('service')
    preview.add_argument('file', type=Path)
    ai = commands.add_parser('ai-policy',help='set workspace-wide optional provider limits')
    ai.add_argument('service')
    ai.add_argument('provider')
    ai.add_argument('--origin',default='')
    ai.add_argument('--price-cents',type=int,default=0)
    ai.add_argument('--monthly-cents',type=int,default=0)
    ai.add_argument('--monthly-bytes',type=int,default=0)
    advice = commands.add_parser('ai-review',help='preview or approve one optional second opinion')
    advice.add_argument('service')
    advice.add_argument('assessment')
    advice.add_argument('--approve')
    validate = commands.add_parser('rule-assess', help='record a scoped offline rule assessment')
    validate.add_argument('service')
    validate.add_argument('file', type=Path)
    validate.add_argument('--local-models', action='store_true')
    feed = commands.add_parser('reputation', help='preview or approve an IP reputation snapshot')
    feed.add_argument('service')
    feed.add_argument('file', type=Path)
    for key in ('source', 'terms', 'expires'):
        feed.add_argument('--' + key, required=True)
    feed.add_argument('--approve-sha256')
    feed.add_argument('--reason')
    onboard = commands.add_parser('add-service', help='test and optionally save a new HTTPS monitor')
    for field in ('service','owner','hostname','product','build','upstream','path'):
        onboard.add_argument('--'+field)
    onboard.add_argument('--ca',type=Path)
    onboard.add_argument('--test-only',action='store_true',help='print results without saving')
    onboard.add_argument('--workflows',action='store_true',help='run six extra checks on an opted-in lab fixture')
    rdg = commands.add_parser('rd-gateway-demo',help='rehearse isolated HTTPS streams and optional UDP')
    rdg.add_argument('--seconds',type=int,default=5)
    rdg.add_argument('--udp',action='store_true')
    commands.add_parser('infrastructure-demo',help='check LDAP, SNMP and MQTT on loopback')
    commands.add_parser('identity-demo',help='check signed identity decisions on a local TCP relay')
    commands.add_parser('mail-demo',help='run disposable SMTP, IMAP and POP3 checks')
    commands.add_parser('dns-demo',help='run a disposable DNS exercise on UDP and TCP')
    dns = commands.add_parser('dns-lab',help='start the restricted loopback DNS lab')
    dns.add_argument('upstream',type=int)
    dns.add_argument('--port',type=int,default=0)
    dns.add_argument('--allow',action='append',default=[],metavar='NAME:TYPE')
    group = commands.add_parser('transport-group', help='check or start a private TCP/UDP listener plan')
    group.add_argument('file', type=Path)
    mode = group.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--approve', metavar='SHA256')
    relay = commands.add_parser('relay-lab', help='run an isolated IPv4 loopback TCP or UDP relay')
    relay.add_argument('protocol', choices=('tcp','udp'))
    relay.add_argument('upstream', type=int)
    relay.add_argument('--port', type=int, default=0)
    relay.add_argument('--allow', action='append', default=[])
    relay.add_argument('--limit', type=int, default=16)
    relay.add_argument('--idle', type=float, default=30)
    serve = commands.add_parser('serve', help='start the loopback HTTPS lab with monitoring by default')
    serve.add_argument('service')
    serve.add_argument('--health-interval', type=int, help='check wizard route every 30 to 3600 seconds')
    window = commands.add_parser('health-maintenance',help='schedule or cancel a health check pause')
    window.add_argument('service')
    window.add_argument('--start',help='UTC in YYYY-MM-DDTHH:MM:SSZ format, default now')
    choice = window.add_mutually_exclusive_group(required=True)
    choice.add_argument('--minutes',type=int)
    choice.add_argument('--cancel',action='store_true')
    deps = commands.add_parser('health-dependencies',help='replace the direct dependencies of a service')
    deps.add_argument('service')
    targets = deps.add_mutually_exclusive_group(required=True)
    targets.add_argument('--requires',nargs='+',metavar='SERVICE')
    targets.add_argument('--clear',action='store_true')
    commands.add_parser('health-report',help='summarize saved health checks across the workspace')
    commands.add_parser('health-status',help='last saved automatic health check').add_argument('service')
    commands.add_parser('response-code', help='authorize a local response browser session').add_argument('service')
    serve.add_argument('--response-port', type=int, help='optional local administrator response app port')
    serve.add_argument('--ca', required=True, type=Path)
    serve.add_argument('--port', type=int, default=9443)
    serve.add_argument('--event-wal', action='store_true',
                       help='enable persistent SQLite write-ahead logging for the local workspace')
    serve.add_argument('--workers', default='1', help='Linux monitor workers, 1 to 128 or auto (default 1)')
    serve.add_argument('--connections', type=int, help='TLS connections per worker, 1 to 200 (default 32)')
    serve.add_argument('--session-requests', type=int, default=1,
                       help='sequential requests per connection, 1 to 4096 (default 1)')
    serve.add_argument('--identity', nargs=3, type=Path, metavar=('CHAIN', 'KEY', 'ISSUER_CA'))
    track = commands.add_parser('certificate-track', help='record public X.509 metadata for any protocol')
    track.add_argument('service')
    track.add_argument('label')
    track.add_argument('certificate', type=Path)
    track.add_argument('--protocol', required=True)
    track.add_argument('--port', type=int)
    track.add_argument('--purpose', choices=('server', 'client', 'issuer', 'signing', 'other'), required=True)
    commands.add_parser('certificate-list').add_argument('service', nargs='?')
    trap = commands.add_parser('honeypot', help='start an isolated, passive loopback decoy')
    trap.add_argument('service')
    trap.add_argument('--port', type=int, default=0)
    for name in ('evidence', 'evidence-export', 'evidence-verify', 'report-preview',
                 'report-send', 'report-cancel'):
        cmd = commands.add_parser(name)
        cmd.add_argument('service')
        if name in ('evidence-export', 'evidence-verify'):
            cmd.add_argument('file', type=Path)
        if name.startswith('report-'):
            cmd.add_argument('--channel', required=True, choices=('private', 'community'))
        if name in ('report-preview', 'report-send'):
            cmd.add_argument('--destination')
        if name == 'report-send':
            cmd.add_argument('--approval', required=True)
    compat = commands.add_parser('compatibility', help='compare a dedicated loopback fixture and gateway')
    compat.add_argument('service')
    compat.add_argument('--fixture', required=True, choices=('IIS', 'Apache', 'Nginx'))
    compat.add_argument('--ca', required=True, type=Path)
    probe = commands.add_parser('probe', help='verify a loopback HTTPS origin identity')
    probe.add_argument('service')
    probe.add_argument('--ca', required=True, type=Path)
    cert = commands.add_parser('certificate', help='issue or refresh a private lab certificate')
    cert.add_argument('service')
    cert.add_argument('--rotate', action='store_true')
    plan = commands.add_parser('template-preview', help='preview inherited monitor settings by rollout group')
    plan.add_argument('file', type=Path)
    client = commands.add_parser('client-report', help='export one customer summary with minimized fields')
    client.add_argument('output', type=Path)
    client.add_argument('--format', choices=('html', 'json'), default='html')
    report = commands.add_parser('report', help='write an offline HTML snapshot')
    report.add_argument('output', type=Path)
    sizing = commands.add_parser('sizing', help='export an offline VM sizing wizard')
    sizing.add_argument('--export', type=Path, required=True)
    panel = commands.add_parser('dashboard', help='launch the disposable browser demo')
    panel.add_argument('--port', type=int, default=8787)
    panel.add_argument('--open', action='store_true', help='open the local dashboard in your browser')
    panel.add_argument('--export', type=Path, help='write a standalone, offline replay and exit')
    lab = commands.add_parser('gateway-lab',help='start the persistent synthetic HTTPS monitor')
    lab.add_argument('--prepare',action='store_true',help='seed an empty atlas workspace')
    lab.add_argument('--once',action='store_true',help='test both routes and exit')
    commands.add_parser('gateway-demo', help='run a disposable loopback HTTPS rehearsal')
    sample = commands.add_parser('demo', help='generate a fictional HTML report without saving state')
    sample.add_argument('output', type=Path, nargs='?', default=Path('pr0tect-demo.html'))
    return parser.parse_args(argv)


def run(args):
    if args.command in ('init', 'upgrade'):
        login, seed = prompt(args.scope, new=True, admin=True)
        initialize(args.state, login.tenant, login, seed, upgrade=args.command == 'upgrade')
        return {'tenant': login.tenant, 'state': str(args.state)}
    if args.command == 'sizing':
        from .sizing import offline
        content = offline()
        with args.export.open('xb') as output:
            output.write(content)
        return {'planner': str(args.export.absolute())}
    if args.command == 'dashboard':
        from .dashboard import dashboard
        return dashboard(args)
    if args.command == 'rd-gateway-demo':
        import asyncio
        from .rd_gateway_lab import demo as rd_demo
        return asyncio.run(rd_demo(args.seconds,args.udp))
    if args.command == 'infrastructure-demo':
        import asyncio
        from .infrastructure_lab import demo as infrastructure_demo
        return asyncio.run(infrastructure_demo())
    if args.command == 'identity-demo':
        import asyncio
        from .identity_demo import demo as identity_demo
        return asyncio.run(identity_demo())
    if args.command == 'mail-demo':
        import asyncio
        from .mail_lab import demo as mail_demo
        return asyncio.run(mail_demo())
    if args.command == 'dns-demo':
        import asyncio
        from .dns_lab import demo as dns_demo
        return asyncio.run(dns_demo())
    if args.command == 'gateway-demo':
        from .lab import demo as gateway_demo
        return gateway_demo()
    if args.command == 'demo':
        save_report(args.output, demo(), demo=True)
        return {'report': str(args.output.absolute())}
    login, _ = prompt(args.scope)
    with open_inventory(args.state, login) as inventory:
        if args.command != 'session':
            return execute(args, inventory)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            try:
                line = input(f'{inventory.tenant}/{inventory.user}> ')
                if line.strip() in ('exit', 'quit') or time.monotonic() >= deadline:
                    break
                command = arguments(shlex.split(line))
                if command.command in ('rd-gateway-demo', 'infrastructure-demo', 'identity-demo', 'mail-demo', 'dns-demo', 'dns-lab', 'relay-lab', 'transport-group', 'advisory-watch', 'feed-sync', 'session', 'init', 'upgrade', 'demo', 'gateway-demo', 'dashboard', 'sizing') or command.scope:
                    raise Invalid('Use a separate invocation for this command.')
                command.state = args.state
                print(json.dumps(execute(command, inventory), indent=2))
            except EOFError:
                break
            except Invalid as error:
                print(str(error), file=sys.stderr)
            except (SystemExit, ValueError, OSError, sqlite3.Error):
                print('Command failed. Check arguments and workspace.', file=sys.stderr)
        return {'session': 'closed'}


def execute(args, inventory):
    if args.command == 'firewall-reconcile':
        from .firewall import reconcile
        return reconcile(inventory, args.service, args.target, args.after)
    if args.command in ('firewall-preview','firewall-review'):
        from . import firewall
        if args.command=='firewall-preview':
            return firewall.preview(inventory,args.service,args.target,args.address,args.minutes)
        return firewall.transition(inventory,args.service,args.target,args.ref,args.action)
    if args.command == 'm0nitor-report':
        from .network_report import report
        return report(inventory,args)
    if args.command == 'rem0te-check':
        from .rem0te import check_file
        return check_file(inventory,args)
    if args.command in ('customer-route','customer-plan'):
        from . import clientst0r
        if args.command=='customer-route':
            return clientst0r.route(inventory,args.service,args.connection,args.organization,args.approve)
        return clientst0r.plan(inventory,args.connection,args.after)
    if args.command.startswith('connect-'):
        from . import connect
        from .advisories import _read
        from .profile import _unique
        inventory.require(admin=True)
        def read_json(path):
            try:
                return json.loads(_read(path,4096).decode('utf-8'), object_pairs_hook=_unique)
            except (ValueError, RecursionError):
                raise Invalid('Invalid Connect file.') from None
        if args.command == 'connect-bind':
            return connect.bind(inventory,args.service,read_json(args.config))
        if args.command == 'connect-receive':
            return connect.receive(inventory,args.connection,read_json(args.headers),_read(args.body,8192))
        if args.command == 'connect-revoke':
            return connect.revoke(inventory,args.connection)
        return connect.status(inventory,args.service)
    if args.command == 'ai-policy':
        from .advisory_ai import configure
        return configure(inventory,args.service,args.provider,args.origin,args.price_cents,
                         args.monthly_cents,args.monthly_bytes)
    if args.command == 'ai-review':
        from .advisory_ai import preview,consult
        if args.approve is None:
            return preview(inventory,args.service,args.assessment)
        return consult(inventory,args.service,args.assessment,args.approve)
    if args.command == 'rule-assess':
        from .simulation import read_candidate
        from .validation import evaluate
        candidate = read_candidate(inventory, args.service, args.file)['candidate']
        return evaluate(inventory, args.service, json.dumps(candidate).encode(), models=args.local_models)
    if args.command in ('rule-draft', 'rule-preview'):
        from .simulation import draft, read_candidate
        if args.command == 'rule-preview':
            return read_candidate(inventory, args.service, args.file)
        return draft(inventory, args.service, args.review_id, args.route, args.methods, args.expires)
    if args.command.startswith('feed-'):
        from . import advisories, offline
        if args.command == 'feed-status':
            return offline.status(inventory)
        inventory.require(admin=True)
        if args.command == 'feed-sync':
            import asyncio
            from . import recall_sync
            check = recall_sync.watch if args.watch else recall_sync.once
            return asyncio.run(check(inventory, args.source, args.url))
        packet = offline.read_packet(args.packet)
        if args.command == 'feed-authority':
            return offline.authorize(inventory,args.source,args.kind,args.root_key,packet)
        if args.command == 'feed-recall':
            return offline.recall(inventory,args.source,packet)
        return offline.update(inventory,args.source,packet,advisories._read(args.file),
                              approval=getattr(args,'approve_sha256',None))
    if args.command.startswith('advisory-'):
        from . import advisories
        if args.command == 'advisory-history':
            return advisories.history(inventory, args.source, args.revision)
        if args.command == 'advisory-list':
            return advisories.catalog(inventory)
        if args.command == 'advisory-review':
            from .exposure import review
            return review(inventory, args.service, args.identifier, start=args.start, end=args.end,
                          required=args.require, save=args.save)
        if args.command == 'advisory-reviews':
            from .reviews import saved
            if args.output and not args.id:
                raise Invalid('Choose a saved review before exporting it.')
            result = saved(inventory, args.service, args.id)
            if args.output:
                from .report import save_review
                save_review(args.output, result)
                return dict(review_id=args.id, report=str(args.output.absolute()))
            return result
        if args.command == 'advisory-gap':
            from .exposure import record_gap
            return record_gap(inventory, args.service, args.start, args.end, args.reason)
        action = advisories.watch if args.command == 'advisory-watch' else advisories.refresh
        return action(inventory, args.source, args.kind, args.terms, args.file)
    if args.command.startswith('baseline'):
        from . import baseline
        if args.command == 'baseline':
            return baseline.current(inventory, args.service)
        if args.command == 'baseline-preview':
            return baseline.preview(inventory, args.service, args.start, args.end)
        return baseline.approve(inventory, args.service, args.start, args.end, args.expect,
                                args.approve_sha256, args.reason)
    if args.command in ('certificate-track', 'certificate-list'):
        if args.command == 'certificate-list':
            from .registry import assets
            return assets(inventory, args.service)
        from .identity import track
        return track(inventory, args.service, args.label, args.protocol, args.purpose,
                     args.certificate, port=args.port)
    if args.command == 'reputation':
        from .sources import reputation_update
        inventory.require(admin=True)
        with args.file.open('rb') as stream:
            raw = stream.read(MAX_BYTES+1)
        return reputation_update(inventory, args.service, raw, args.source, args.terms,
                                 args.expires, approve=args.approve_sha256, reason=args.reason)
    if args.command == 'response-code':
        from .response import issue
        if not sys.stdout.isatty():
            raise Invalid('Response authorization requires an interactive terminal.')
        return dict(code=issue(inventory, args.service), valid_seconds=120)
    if args.command == 'add-service':
        import asyncio
        from .onboarding import interactive
        return asyncio.run(interactive(inventory,args))
    if args.command == 'dns-lab':
        import asyncio
        from .dns_lab import serve
        return asyncio.run(serve(inventory,args))
    if args.command == 'transport-group':
        import asyncio
        from .transport_group import serve
        return asyncio.run(serve(inventory, args))
    if args.command == 'relay-lab':
        import asyncio
        from .relay import serve
        return asyncio.run(serve(inventory,args))
    if args.command == 'health-maintenance':
        from .maintenance import change
        if not args.cancel and not args.minutes:
            raise Invalid('Choose a positive duration or use --cancel.')
        return change(inventory,args.service,0 if args.cancel else args.minutes,args.start)
    if args.command == 'gateway-lab':
        import asyncio
        from .persistent_lab import run
        return asyncio.run(run(args.state,inventory,setup=args.prepare,once=args.once))
    if args.command == 'health-dependencies':
        from .dependencies import update
        return update(inventory,args.service,args.requires or [])
    if args.command == 'health-report':
        from .health_watch import report
        return report(inventory)
    if args.command == 'health-status':
        from .health_watch import status
        return status(inventory,args.service)
    if args.command == 'serve':
        import asyncio
        from .gateway import serve
        return asyncio.run(serve(args.state, inventory, args.service, args.ca, args.port, args.identity,
                                 connections=args.connections, session_requests=args.session_requests,
                                 event_wal=args.event_wal, workers=args.workers, response_port=args.response_port,
                                 health_interval=args.health_interval))
    if args.command == 'honeypot':
        import asyncio
        from .honeypot import serve
        return asyncio.run(serve(args.state, inventory, args.service, args.port))
    if args.command in ('evidence', 'evidence-export', 'evidence-verify', 'report-preview',
                        'report-send', 'report-cancel'):
        from .evidence import Evidence, MAX_EXPORT
        from . import reporting
        evidence = Evidence(inventory, args.service)
        if args.command == 'evidence':
            return evidence.summary()
        if args.command == 'evidence-export':
            return evidence.save(args.file)
        if args.command == 'evidence-verify':
            with args.file.open('rb') as source:
                return evidence.verify(source.read(MAX_EXPORT + 1))
        if args.command == 'report-cancel':
            return reporting.cancel(evidence, channel=args.channel)
        url = reporting.destination(args.channel, args.destination)
        if args.command == 'report-preview':
            return reporting.preview(evidence, url, channel=args.channel)
        return reporting.deliver(evidence, url, args.approval, channel=args.channel)
    if args.command == 'compatibility':
        import asyncio
        from .compatibility import check
        return asyncio.run(check(args.state, inventory, args.service, args.ca, args.fixture))
    if args.command == 'probe':
        from .certificates import probe_upstream
        return probe_upstream(inventory, args.service, args.ca)
    if args.command == 'certificate':
        from .certificates import LabTLS
        return LabTLS(args.state, inventory, args.service).refresh(rotate=args.rotate)
    if args.command == 'add-viewer':
        inventory.require(admin=True)
        viewer, _ = prompt(f'{inventory.tenant}/{args.name}', new=True)
        return inventory.add_viewer(viewer)
    if args.command == 'disable':
        return inventory.disable(args.name)
    if args.command == 'policy-trace':
        from .trace import offline
        inventory.require(admin=True)
        with args.sample.open('rb') as stream:
            return offline(inventory, args.service, args.revision, stream.read(MAX_BYTES + 1))
    if args.command in ('inspect', 'apply', 'policy-save'):
        inventory.require(admin=True)
        with args.file.open('rb') as stream:
            data = stream.read(MAX_BYTES + 1)
        if args.command == 'inspect':
            return inventory.inspect(data)
        if args.command == 'policy-save':
            return inventory.save_policy(data, args.expect, args.reason)
        return inventory.apply(data, args.expect, args.reason, approved=args.approve_sha256)
    if args.command in ('show', 'policy'):
        return inventory.show(args.service, args.revision, policy=args.command == 'policy')
    if args.command in ('history', 'policy-history'):
        return inventory.history(args.service, policy=args.command == 'policy-history')
    if args.command == 'queue':
        return inventory.queue_review(args.service)
    if args.command == 'run':
        return inventory.run_review(args.service, args.job)
    if args.command == 'result':
        return inventory.review_result(args.service, args.job)
    if args.command == 'events':
        return inventory.events(args.service, workers_only=args.workers_only)
    if args.command == 'list':
        return inventory.snapshot()
    if args.command == 'client-report':
        from .client_report import export
        return export(inventory, args.output, args.format)
    if args.command == 'template-preview':
        from .templates import preview
        inventory.require(admin=True)
        with args.file.open('rb') as stream:
            return preview(inventory, stream.read(MAX_BYTES + 1))
    if args.command == 'report':
        from .registry import assets
        save_report(args.output, dict(inventory.snapshot(), certificates=assets(inventory)))
        return {'tenant': inventory.tenant, 'report': str(args.output.absolute())}


def main(argv=None):
    try:
        args = arguments(argv)
        result = run(args)
        print(json.dumps(result, indent=2))
        return int(args.command == 'feed-sync' and result['attention'])
    except KeyboardInterrupt:
        return 130
    except Invalid as error:
        message = str(error)
    except ImportError:
        message = 'Install the lab dependencies from requirements.txt.'
    except FileExistsError:
        message = 'Destination exists. Choose a new directory or output file.'
    except FileNotFoundError:
        message = 'File or workspace missing. Check paths and run init for a new tenant.'
    except (EOFError, OSError, sqlite3.Error, KeyError, ValueError):
        message = 'Operation failed. Check permissions, storage, operator identity and database.'
    print(f'pr0tect: {message}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
