"""Fixed synthetic worker comparisons. Separate client and origin, loopback addresses only."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import platform
import ssl
import tempfile
import time

from capacity_lab import Client, Shape, child, require, serve_origin, traffic, ask, commands
from lab_support import Account, save
from pr0tect.certificates import LabTLS
from pr0tect.lab import HOST, ORIGIN, ROOT, profile
from pr0tect.pool import Pool
from pr0tect.store import stamp, utcnow


def resources(pids):
    ticks = os.sysconf('SC_CLK_TCK')
    cpu = memory = 0
    for pid in pids:
        proc = Path('/proc') / str(pid)
        stat = (proc/'stat').read_text().rsplit(')',1)[1].split()
        cpu += int(stat[11]) + int(stat[12])
        memory += int(next(line for line in (proc/'status').read_text().splitlines()
                           if line.startswith('VmHWM:')).split()[1])
    return cpu/ticks, memory/1024


class Measured(Pool):
    def report(self):
        stats = self.status()
        cpu, memory = resources([os.getpid(), *(s.process.pid for s in self.slots)])
        return dict(stats, cpu_seconds=cpu, summed_peak_mib=round(memory, 2))


async def supervise(pipe, state, account, ca, count):
    with account.open() as inventory:
        pool = Measured(state, inventory, 'portal', ca, count, connections=200,
                        session_requests=4096, event_wal=True)
        try:
            await pool.start()
            pipe.send(pool.port)
            await commands(pipe, pool)
        finally:
            await pool.close()


async def settle(pipe, count, expected):
    for _ in range(250):
        result = ask(pipe, 'stats')
        rows = result['slots']
        require(result['workers']==result['ready'] and all(s['generation']==1 for s in rows),
                'Unexpected worker restart')
        require(not any(result[key] for key in ('write_errors','rejected','gaps','findings')),
                'Unexpected decision, audit loss, gap or rejection')
        if sum(s['committed'] for s in rows) == expected:
            require(sum(s['active'] for s in rows)==count, 'Session dropped')
            return result
        await asyncio.sleep(.01)
    raise RuntimeError('Missing audit records')


async def measure(pipe, port, ca, workers, connections, rate, seconds):
    shape = Shape(0, 0, connections, rate)
    clients = []
    ctx = ssl.create_default_context(cafile=ca)
    try:
        for proto in ('http/1.1','h2'):
            ctx = ssl.create_default_context(cafile=ca)
            ctx.set_alpn_protocols([proto])
            for _ in range(connections//40):
                group = await asyncio.gather(*(Client.connect(port,ctx,proto) for _ in range(20)))
                clients.extend(group)
                await asyncio.gather(*(c.request('read') for c in group))
        require(len(clients)==connections, 'Wrong number of clients')
        await traffic(clients, 4, shape)
        base = connections + 4*rate
        start = await settle(pipe, connections, base)
        sizes = [s['active'] for s in start['slots']]
        require(max(sizes)-min(sizes)<=1 and min(sizes)>0,'Uneven admission')
        before = time.monotonic()
        measurements = await traffic(clients, seconds, shape)
        end = await settle(pipe, connections, base+measurements['requests'])
        duration = time.monotonic()-before
        counts = [b['committed']-a['committed'] for a,b in zip(start['slots'],end['slots'])]
        require(min(counts)>0 and sum(counts)==measurements['requests'], 'Missing work')
        return dict(workers=workers, connections=connections, offered=rate, **measurements,
                    connections_by_worker=sizes, committed_by_worker=counts, write_errors=end['write_errors'],
                    gaps=end['gaps'], rejected=end['rejected'], findings=end['findings'],
                    summed_peak_mib=end['summed_peak_mib'],
                    cpu_seconds=round(end['cpu_seconds']-start['cpu_seconds'],3),
                    elapsed_with_audit=round(duration,3))
    finally:
        for client in clients:
            client.writer.close()
        await asyncio.gather(*(c.writer.wait_closed() for c in clients),return_exceptions=True)


def run(trials):
    cpus = sorted(os.sched_getaffinity(0))
    require(len(cpus)>=4, 'Separate gateway, origin and client CPUs required')
    server, origin, client = cpus[:-3], cpus[-3], cpus[-2:]
    print(json.dumps(dict(started=stamp(utcnow()), gateway_cpus=server, origin_cpu=origin,
                          client_cpus=client, python=platform.python_version(), tls=ssl.OPENSSL_VERSION,
                          warm=4, journal='WAL', synchronous='FULL')),flush=True)
    os.sched_setaffinity(0,client)
    try:
        for count, active, rate, seconds in trials:
            with tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)/'inventory'
                account = Account(state)
                with account.open() as inv:
                    save(inv, profile(ORIGIN,8443))
                    tls = LabTLS(state,inv,'origin')
                    tls.refresh()
                with child([origin],serve_origin,tls.live) as (_,port):
                    with account.open() as inv:
                        save(inv, profile(HOST,port))
                        policy = json.loads((ROOT/'examples/portal-policy.json').read_bytes())
                        policy['routes'].append(dict(path='/upload',methods=['POST'],max_bytes=262144,
                                                     inspection_bytes=262144,content_types=[]))
                        inv.save_policy(json.dumps(policy).encode(),0,'Worker comparison')
                    with child(server,supervise,state,account,tls.public_root,count) as (pipe,listener):
                        row = asyncio.run(measure(pipe,listener,tls.public_root,count,active,rate,seconds))
                    print(json.dumps(row),flush=True)
    finally:
        os.sched_setaffinity(0,cpus)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--profile',choices=('smoke','compare','many'),default='smoke')
    run({'smoke': [(2,40,60,4)],
         'compare': [(workers,200,260,20) for workers in (1,2,4)],
         'many': [(workers,400,400,20) for workers in (10,40)]}[parser.parse_args().profile])
