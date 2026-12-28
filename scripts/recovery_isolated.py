"""Measure signed rollback under synthetic traffic in three local processes.

No remote addresses, credentials or policy inputs. Shares one host: not target-lab
evidence. Keep the single-event-loop recovery_load test as a distinct regression.
"""
import asyncio
from contextlib import closing
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import sqlite3
import ssl
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from capacity_evidence import source_identity
from capacity_lab import Client, ObservedGateway, Shape, ask, child, require, traffic
from lab_support import Account, save
from pilot_support import Pilot
from pr0tect.certificates import LabTLS
from pr0tect.coverage import fingerprint
from pr0tect.gateway import MAX_CONNECTIONS
from pr0tect.lab import ORIGIN, echo, profile, request
from pr0tect.monitor import RULE_DIGEST
from pr0tect.publisher import Trust, delegate, public
from pr0tect.rollout import Stage
from pr0tect.store import stamp, utcnow

LOAD = Shape(4, 8, MAX_CONNECTIONS-1, 260)
WARM = 2
SECONDS = 10
PROTOCOLS = ('http/1.1', 'h2')


def driver_identity():
    root = Path(__file__).resolve().parents[1]
    paths = ('scripts/recovery_isolated.py', 'scripts/pilot_support.py',
             'examples/atlas-osv.json')
    table = {p: hashlib.sha256((root/p).read_bytes()).hexdigest() for p in paths}
    table['capacity_source'] = source_identity(root)
    return hashlib.sha256(json.dumps(table, sort_keys=True).encode()).hexdigest()


async def serve_echo(channel, identity):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(identity)
    context.set_alpn_protocols(['http/1.1'])
    # Use the same nonpersistent synthetic origin as recovery_load.
    server = await asyncio.start_server(echo, '127.0.0.1', 0, ssl=context, backlog=256)
    async with server:
        channel.send(dict(port=server.sockets[0].getsockname()[1],
                          cpus=sorted(os.sched_getaffinity(0))))
        require(await asyncio.to_thread(channel.recv) == 'stop', 'Unexpected origin command')


async def serve_rollback(channel, state, account, ca, origin_port):
    resource.setrlimit(resource.RLIMIT_AS, (LOAD.memory << 30,) * 2)
    with account.open() as inventory, closing(sqlite3.connect(state/'lab-trust.sqlite')) as db:
        fixture = Pilot()
        fixture.inv = inventory
        root, fixture.publisher = (Ed25519PrivateKey.generate() for _ in range(2))
        fixture.trust = Trust(db, public(root))
        fixture.trust.recover(delegate(root, 1, public(fixture.publisher), []))
        fixture.prepare(origin_port)
        token = fixture.bundle()
        stage = Stage(inventory, 'portal', fixture.trust)
        stage.monitor(token)
        gateway = ObservedGateway(state, inventory, 'portal', ca, connections=MAX_CONNECTIONS,
                                  session_requests=4096, event_wal=True)
        gateway.attach(stage)
        gateway.reset()
        await gateway.start()
        try:
            channel.send(dict(port=gateway.port, cpus=sorted(os.sched_getaffinity(0)),
                              memory_limit=resource.getrlimit(resource.RLIMIT_AS)[0]))
            while True:
                command = await asyncio.to_thread(channel.recv)
                if command == 'stop':
                    break
                if command == 'reset':
                    gateway.reset()
                elif command == 'promote':
                    until = stamp(utcnow()+timedelta(minutes=30))
                    stage.promote(fingerprint([stage.summary(), until]), until)
                elif command == 'rollback':
                    stage.rollback(token['data']['digest'], 'false-positive')
                    require([row['action'] for row in stage.timeline()] ==
                            ['monitor', 'promote', 'rollback'], 'Approval history mismatch')
                else:
                    require(command == 'stats', 'Unexpected gateway command')
                # Reply only with counters and mode, never fixture credentials or keys.
                channel.send(dict(gateway.report(), mode=stage.state['mode']))
        finally:
            await gateway.close()


async def exercise(port, ca, channel, protocol):
    async def query(command):
        # Blocking IPC on the local controller must not stall the client loop.
        return await asyncio.to_thread(ask, channel, command)

    async def call(verb='POST'):
        return await asyncio.to_thread(request, port, ca, verb, '/preview')

    async def settled(expected, connections):
        async with asyncio.timeout(15):
            while True:
                stats = await query('stats')
                if stats['observed'] >= expected and stats['connections'] == connections:
                    break
                await asyncio.sleep(.01)
        require(stats['observed'] == expected and not stats['lost'], 'Audit accounting mismatch')
        return stats

    for verb in ('GET', 'POST'):
        require((await call(verb))[0] == 200, 'Initial monitor request failed')
    await settled(2, 0)
    require((await query('promote'))['mode'] == 'enforce', 'Promotion failed')
    require((await call())[0] == 403, 'Expected control denial missing')
    await settled(3, 0)
    context = ssl.create_default_context(cafile=ca)
    context.set_alpn_protocols([protocol])
    clients = []
    try:
        for start in range(0, LOAD.connections, 10):
            clients.extend(await asyncio.gather(*(Client.connect(port, context, protocol)
                           for _ in range(min(10, LOAD.connections-start)))))
        await traffic(clients, WARM, LOAD)
        await settled(3+WARM*LOAD.rate, LOAD.connections)
        initial = await query('reset')
        require(initial['connections'] == LOAD.connections and initial['mode'] == 'enforce',
                'Wrong starting state')
        async with asyncio.TaskGroup() as group:
            load = group.create_task(traffic(clients, SECONDS, LOAD))
            async with asyncio.timeout(15):
                while (await query('stats'))['observed'] < SECONDS*LOAD.rate//2:
                    await asyncio.sleep(.01)
            require((await call())[0] == 403, 'Expected denial under load missing')
            async with asyncio.timeout(5):
                while (await query('stats'))['connections'] != LOAD.connections:
                    await asyncio.sleep(.01)
            require(not load.done(), 'Background load ended before recovery')
            before = (await query('stats'))['observed']
            start = time.perf_counter()
            result = await query('rollback')
            require(result['mode'] == 'quarantined', 'Trial did not quarantine')
            restored = await call()
            recovery = time.perf_counter()-start
            require((restored[0], restored[2]) == (200, b'lab response'), 'Control recovery failed')
            require(not load.done(), 'Background load ended before recovery verification')
            after = (await query('stats'))['observed']
        result = load.result()
        counters = await settled(result['requests']+2, LOAD.connections)
        require(counters['errors'] == 1 and not counters['gaps'] and not counters['lost'],
                'Unexpected response or coverage gap')
        require(counters['observed'] > after >= before >= SECONDS*LOAD.rate//2,
                'Recovery did not take place during background traffic')
        require(counters['mode'] == 'quarantined', 'Unexpected final mode')
        cpu = round(counters['cpu_seconds']*100/(LOAD.cpus*result['elapsed']), 2)
        return dict(protocol=protocol, **result, **counters, before=before, after=after,
                    control=[403, 200], rollback_ms=round(1000*recovery, 3),
                    cpu_pct_of_four=cpu)
    finally:
        for c in clients:
            c.writer.close()
        await asyncio.gather(*(c.writer.wait_closed() for c in clients), return_exceptions=True)


def run():
    cpus = sorted(os.sched_getaffinity(0))
    n = LOAD.cpus
    require(len(cpus) >= n+2, 'Need separate CPUs for gateway, origin and client')
    print(json.dumps(dict(at=stamp(utcnow()), python=platform.python_version(),
          tls=ssl.OPENSSL_VERSION, source_sha256=driver_identity(), rules=RULE_DIGEST,
          scope='local-loopback', gateway_cpus=cpus[:n], origin_cpu=cpus[n],
          client_cpus=cpus[n+1:], address_space_gib=LOAD.memory, warm=WARM,
          offered=LOAD.rate, measured_seconds=SECONDS, journal='WAL', synchronous='FULL')),
          flush=True)
    os.sched_setaffinity(0, cpus[n+1:])
    try:
        for protocol in PROTOCOLS:
            with tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)/'pilot'
                account = Account(state)
                with account.open() as inv:
                    save(inv, profile(ORIGIN, 8443))
                    tls = LabTLS(state, inv, 'origin')
                    tls.refresh()
                with child([cpus[n]], serve_echo, tls.live) as (_, origin):
                    require(origin['cpus'] == [cpus[n]], 'Origin affinity mismatch')
                    with child(cpus[:n], serve_rollback, state, account, tls.public_root,
                               origin['port']) as (pipe, gateway):
                        require(gateway['cpus'] == cpus[:n] and
                                gateway['memory_limit'] == LOAD.memory << 30,
                                'Gateway resource limit mismatch')
                        result = asyncio.run(exercise(gateway['port'], tls.public_root, pipe, protocol))
                    print(json.dumps(result), flush=True)
    finally:
        os.sched_setaffinity(0, cpus)


if __name__ == '__main__':
    run()
