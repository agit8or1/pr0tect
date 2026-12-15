"""Isolated capacity fixture. SSH controls private workers, direct mTLS carries test traffic."""
import argparse
import asyncio
from contextlib import contextmanager, ExitStack
from functools import partial
import hashlib
from importlib.metadata import version
import ipaddress
import json
import os
from pathlib import Path
import platform
import resource
import secrets
import select
import ssl
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capacity_lab as lab
import capacity_recovery as rollback
from pr0tect import gateway
from pr0tect.certificates import _issue, _read, PEM
from pr0tect.sizing import hardware
from review_build import RECORD, subject
from target_capacity import summary

FRONT, BACK = 18443, 19443
NETWORKS = tuple(map(ipaddress.ip_network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
PROFILES = {'smoke':(2,4,1), 'short':(10,30,3), 'full':(300,900,3)}
CONTROL = 'cd "$HOME/pr0tect" && exec .venv/bin/python -EsB -m scripts.distributed_capacity --worker'
require = lab.require


def endpoints(front, back, local):
    if local:
        require(front == back == '127.0.0.1', 'Local check requires loopback')
        return
    require(front != back, 'Use separate guests')
    for value in (front, back):
        address = ipaddress.IPv4Address(value)
        require(str(address) == value and any(address in network for network in NETWORKS),
                'Use canonical private IPv4 addresses')


def identity(nonce):
    candidate = subject()
    require(candidate == json.loads(RECORD.read_bytes()), 'Build inventory mismatch')
    sources = ('distributed_capacity.py','capacity_lab.py','lab_support.py','target_capacity.py',
               'capacity_report.py','review_build.py','capacity_recovery.py','pilot_support.py')
    driver = hashlib.sha256()
    for file in sources:
        driver.update(hashlib.sha256(Path(__file__).with_name(file).read_bytes()).digest())
    boot = Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    require(len(boot) == 36, 'Need a Linux boot identifier')
    require(all(version(name) == expected for name,expected in candidate['requirements'].items()),
            'Runtime packages differ from the pinned dependencies')
    return dict(affinity=sorted(os.sched_getaffinity(0)), boot=hashlib.sha256(nonce.encode()+boot).hexdigest(), limits=hardware(),
                kernel=platform.release(), python=platform.python_version(), tls=ssl.OPENSSL_VERSION,
                revision=candidate['revision'], package_sha256=candidate['package_sha256'],
                driver_sha256=driver.hexdigest(), rules=lab.RULE_DIGEST)


def verify_hosts(hosts, local):
    reference = hosts['client']
    for item in hosts.values():
        for field in ('revision','package_sha256','driver_sha256','rules','python','tls'):
            require(item[field] == reference[field], 'Host software differs')
    if not local:
        require(len({item['boot'] for item in hosts.values()}) == 3, 'Three independent boots required')
        limits = hosts['gateway']['limits']
        require(limits and limits['cpu'] == 4 and len(hosts['gateway']['affinity']) == 4
                and 7 <= limits['ram'] <= 8,
                'Use a four-vCPU gateway with 8 GiB allocated RAM')
    return {role:{k:v for k,v in item.items() if k != 'boot'} for role,item in hosts.items()}


def pair(name):
    now = lab.utcnow()
    issuer = _read(_issue(now, 'Temporary capacity CA'))
    ca = issuer[0].public_bytes(PEM).decode()
    server = _issue(now, name, issuer=issuer, hostname=name).decode()
    client = _issue(now, 'capacity client', issuer=issuer, hostname='client.example', client=True).decode()
    return ca, server, client


def write(root, name, value):
    path = root/name
    with path.open('x') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(value)
    return path


def server_context(folder, config, protocols):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(write(folder,'identity.pem',config['server']))
    context.load_verify_locations(cadata=config['ca'])
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_alpn_protocols(protocols)
    return context


def tell(data):
    print(json.dumps(data, separators=(',',':')), flush=True)


async def receive(reader):
    raw = await asyncio.wait_for(reader.readline(), timeout=1350)
    require(raw and len(raw) < 16384, 'Control channel closed or oversized')
    return json.loads(raw)


async def controls(reader, gw=None):
    tell({'ready':True})
    while True:
        command = await receive(reader)
        if command == 'stop':
            return
        if gw and gw.stage and command in ('promote','rollback'):
            tell(rollback.change(gw.stage,command))
            continue
        require(gw and command in ('stats','reset'), 'Unexpected control message')
        if command == 'reset':
            gw.reset()
        tell(gw.report())


async def serve_front(folder, config, reader, context):
    with ExitStack() as stack:
        if config['recovery']:
            state, inv, stage = rollback.prepare(stack,BACK)
        else:
            state = folder/'pilot'
            inv = stack.enter_context(lab.Account(state).open())
            lab.save(inv, lab.profile(lab.HOST, BACK))
            policy = json.loads((lab.ROOT/'examples/portal-policy.json').read_bytes())
            policy['routes'].append(dict(path='/upload', methods=['POST'], max_bytes=262144,
                                         content_types=[], inspection_bytes=262144))
            inv.save_policy(json.dumps(policy).encode(),0,'Capacity exercise')
        gw = lab.ObservedGateway(state,inv,'portal',write(folder,'back.pem',config['back_ca']),
                                 connections=200,session_requests=4096,event_wal=True)
        gw.trust.load_cert_chain(write(folder,'peer.pem',config['peer']))
        if config['recovery']:
            gw.attach(stage)
        elif not config['enabled']:
            gw.monitor.inspect = lambda *a, **k: dict(mode='monitor',matches=[],inspection='skipped',
                                                       gaps=['baseline'])
        gw.reset()
        gw.prepare()
        gw.journal = gateway.RequestJournal(state,inv,'portal')
        gw.watcher = asyncio.create_task(gw.tls.watch())
        gw.port = FRONT
        # The adapter is confined to this single-use worker. No installed listener is changed.
        with patch.object(gateway,'forward',partial(gateway.forward,address=config['back'])):
            gw.server = await asyncio.start_server(gw.handle,config['front'],FRONT,ssl=context,
                                                    ssl_handshake_timeout=5,limit=gateway.MAX_HEADERS,backlog=256)
            try:
                await controls(reader,gw)
            finally:
                await gw.close()


async def worker():
    reader = asyncio.StreamReader(limit=16384)
    transport,_ = await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader),sys.stdin.buffer)
    try:
        hello = await receive(reader)
        local = hello['local'] is True
        require(local or os.geteuid() != 0, 'Run unprivileged')
        info = identity(hello['nonce'])
        tell(info)
        config = await receive(reader)
        endpoints(config['front'],config['back'],local)
        require(config['role'] in ('gateway','origin') and type(config['enabled']) is bool,'Unknown fixture')
        require(type(config['recovery']) is bool and (not config['recovery'] or config['enabled']),
                'Recovery requires inspection')
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            if config['role'] == 'origin':
                context = server_context(folder,config,['http/1.1'])
                responder = partial(lab.origin,recovery=config['recovery'])
                server = await asyncio.start_server(responder,config['back'],BACK,ssl=context,
                                                    ssl_handshake_timeout=5,backlog=256)
                async with server:
                    await controls(reader)
            else:
                cpus = sorted(os.sched_getaffinity(0))[:4]
                require(len(cpus) == 4,'Four CPUs required')
                os.sched_setaffinity(0,cpus)
                resource.setrlimit(resource.RLIMIT_AS,(8<<30,)*2)
                context = server_context(folder,config,['http/1.1','h2'])
                await serve_front(folder,config,reader,context)
                os.sched_setaffinity(0,info['affinity'])
        require(identity(hello['nonce']) == info, 'Worker changed during trial')
        tell({'stopped':True})
    finally:
        transport.close()


class Channel:
    def __init__(self, process):
        self.process = process

    def send(self, obj):
        self.process.stdin.write(json.dumps(obj).encode()+b'\n')
        self.process.stdin.flush()

    def poll(self, timeout):
        return bool(select.select([self.process.stdout],[],[],timeout)[0])

    def recv(self):
        raw = self.process.stdout.readline(16384)
        require(raw.endswith(b'\n'), 'Worker exited or sent an oversized reply')
        return json.loads(raw)

    def request(self, obj):
        return lab.ask(self,obj)


@contextmanager
def launch(address, local):
    if not local:
        require(str(ipaddress.IPv4Address(address)) == address and
                any(ipaddress.IPv4Address(address) in network for network in NETWORKS),
                'Private guest address required')
    args = ([sys.executable,'-B','-m','scripts.distributed_capacity','--worker'] if local else
            ['ssh','-T','-a','-x','-oBatchMode=yes','-oStrictHostKeyChecking=yes',
             '-oConnectTimeout=10','-oClearAllForwardings=yes','-oServerAliveInterval=30',
             '-oServerAliveCountMax=3',address,CONTROL])
    with subprocess.Popen(args,cwd=lab.ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as process:
        channel = Channel(process)
        try:
            yield channel
            require(channel.request('stop') == {'stopped':True},'Worker cleanup failed')
            require(process.wait(timeout=10) == 0, 'Worker failed')
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


async def measure(front, channel, ca, key, protocol, enabled, warm, seconds, recovery):
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        cert = write(folder,'client.pem',key)
        loaded = False

        async def authenticated(port,ctx,negotiated):
            nonlocal loaded
            if not loaded:
                ctx.load_cert_chain(cert)
                loaded = True
            reader,writer = await asyncio.open_connection(front,port,ssl=ctx,server_hostname=lab.HOST,
                                                      ssl_handshake_timeout=5)
            if writer.get_extra_info('ssl_object').selected_alpn_protocol() != negotiated:
                writer.close()
                raise RuntimeError('Unexpected ALPN')
            return lab.Client(reader,writer,negotiated)

        trust = write(folder,'ca.pem',ca)
        if recovery:
            context = ssl.create_default_context(cafile=trust)
            context.set_alpn_protocols([protocol])
            connect = partial(authenticated,FRONT,context,protocol)
            return await asyncio.wait_for(rollback.measure(connect,channel,seconds),120)
        return await asyncio.wait_for(lab.trial(FRONT,trust,channel,protocol,
                                     enabled,warm,seconds,lab.STANDARD,connect=authenticated),
                                     warm+seconds+120)


def run(profile, directory, front, back, *, local=False, recovery=False):
    endpoints(front,back,local)
    require(not local or profile == 'smoke','Loopback is smoke-only')
    require(local or os.geteuid() != 0,'Run unprivileged')
    warm, seconds, repeats = PROFILES[profile]
    recovery_seconds = rollback.SMOKE_SECONDS if profile=='smoke' else rollback.TARGET_SECONDS
    directory.mkdir(mode=0o700,exist_ok=False)
    nonce = secrets.token_hex(32)
    hosts = {'client':identity(nonce)}
    rows = []
    raw = directory/'capacity.jsonl'
    with raw.open('x') as stream:
        def record(row):
            rows.append(row)
            print(json.dumps(row,sort_keys=True),file=stream,flush=True)
            os.fsync(stream.fileno())

        def execute(protocol, enabled, recovering):
            with ExitStack() as stack:
                workers = {k:stack.enter_context(launch(address,local))
                           for k,address in [('origin',back),('gateway',front)]}
                for role,channel in workers.items():
                    info = channel.request(dict(nonce=nonce,local=local))
                    require(hosts.setdefault(role,info) == info,'Guest restarted or changed')
                metadata = verify_hosts(hosts,local)
                if not rows:
                    record(dict(at=lab.stamp(lab.utcnow()),hosts=metadata,
                                topology='loopback' if local else 'three guests',
                                gateway_cpus=metadata['gateway']['affinity'][:4],address_space_gib=8,journal='WAL',
                                synchronous='FULL',warm=warm,offered=lab.STANDARD.rate))
                ca, server, key = pair(lab.HOST)
                root, origin, peer = pair(lab.ORIGIN)
                options = dict(front=front,back=back,enabled=enabled,recovery=recovering)
                for role, details in [('origin',dict(ca=root,server=origin)),
                                      ('gateway',dict(ca=ca,server=server,back_ca=root,peer=peer))]:
                    require(workers[role].request(dict(role=role,**options,**details)) == {'ready':True},
                            'Worker not ready')
                duration = recovery_seconds if recovering else seconds
                result = asyncio.run(measure(front,workers['gateway'],ca,key,protocol,enabled,warm,duration,recovering))
            return result

        recoveries = []
        for protocol in ('http/1.1','h2'):
            if recovery or profile=='full':
                event = dict(protocol=protocol,**execute(protocol,True,True))
                recoveries.append(event)
                write(directory,'recovery-'+protocol.replace('/','-')+'.json',json.dumps(event,sort_keys=True)+'\n')
                print(protocol,'rollback',event['rollback_ms'],'ms',flush=True)
            for number in range(1,repeats+1):
                for enabled in ((False,True) if number%2 else (True,False)):
                    result = execute(protocol,enabled,False)
                    record(dict(protocol=protocol,trial=number,inspection=enabled,**result))
                    print(protocol,number,'monitor' if enabled else 'baseline',result['rate'],'requests/s',flush=True)
    require(identity(nonce) == hosts['client'],'Client changed during capture')
    report = dict(profile=profile,topology=rows[0]['topology'],production_approved=False,
                  completed_trials=len(rows)-1,sha256=hashlib.sha256(raw.read_bytes()).hexdigest())
    report['throughput_misses'] = [dict(protocol=r['protocol'],trial=r['trial'],
                                       inspection=r['inspection'],rate=r['rate'])
                                   for r in rows[1:] if r['rate'] < 250]
    if profile != 'smoke':
        report.update(summary(rows,profile=='full'))
    if recoveries:
        report.update(recovery=recoveries,recovery_limits_met=rollback.summarize(recoveries,recovery_seconds))
        report['combined_limits_met'] = (profile=='full' and not local and report['all_pairs_met']
                                         and report['recovery_limits_met'])
    write(directory,'report.json',json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['--worker']:
        asyncio.run(worker())
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('profile',choices=PROFILES)
        parser.add_argument('output',type=Path)
        parser.add_argument('--gateway')
        parser.add_argument('--origin')
        parser.add_argument('--loopback',action='store_true')
        parser.add_argument('--recovery',action='store_true',help='include signed rollback in smoke or short runs (automatic for full)')
        args = parser.parse_args()
        if args.loopback:
            if args.gateway or args.origin or args.profile != 'smoke':
                parser.error('Loopback accepts smoke only, without addresses.')
            args.gateway = args.origin = '127.0.0.1'
        elif not args.gateway or not args.origin:
            parser.error('Supply both dedicated guest addresses.')
        print(json.dumps(run(args.profile,args.output,args.gateway,args.origin,local=args.loopback,recovery=args.recovery),indent=2))
