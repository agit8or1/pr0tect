"""Fixed, local-only capacity exercise. No target, credential or remote endpoint input."""
import argparse
import hashlib
import asyncio
from contextlib import contextmanager, suppress
import json
import math
import multiprocessing
import os
from pathlib import Path
import platform
import resource
import ssl
import tempfile
import time
from typing import NamedTuple

from h2.connection import H2Connection
from h2.settings import SettingCodes
from h2.events import ConnectionTerminated, DataReceived, ResponseReceived, StreamEnded, StreamReset

from lab_support import Account, save
from pr0tect.certificates import LabTLS
from pr0tect.gateway import Gateway
from pr0tect.lab import HOST, ORIGIN, ROOT, profile
from pr0tect.monitor import RULE_DIGEST
from pr0tect.store import stamp, utcnow

class Shape(NamedTuple):
    cpus: int
    memory: int
    connections: int
    rate: int


# Four percent above the comparison rate allows time to drain the last replies.
STANDARD = Shape(4, 8, 200, 260)
SMALL = Shape(2, 4, 40, 52)
CASES = {
    'read': (b'GET', b'/preview', b''),
    'json': (b'POST', b'/publish', b'"' + b'x'*8190 + b'"'),
    'upload': (b'POST', b'/upload', b'a'*262144)
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


async def origin(reader, writer, *, recovery=False):
    """Persistent synthetic origin for the three test workflows only."""
    try:
        while True:
            headers = await reader.readuntil(b'\r\n\r\n')
            rows = headers.split(b'\r\n')
            method, path, _ = rows[0].split()
            size = next((int(line.split(b':', 1)[1]) for line in rows[1:]
                         if line.lower().startswith(b'content-length:')), 0)
            if not 0 <= size <= 262144:
                break
            data = await reader.readexactly(size)
            if ((method, path, data) not in CASES.values() and
                    not (recovery and (method,path,data)==(b'POST',b'/preview',b''))):
                break
            body = data or b'lab response'
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: '
                         + str(len(body)).encode() + b'\r\n\r\n' + body)
            await writer.drain()
            if b'connection: close' in headers.lower():
                break
    except (asyncio.IncompleteReadError, OSError, ValueError):
        pass
    finally:
        writer.close()


class Client:
    def __init__(self, reader, writer, protocol):
        self.reader, self.writer = reader, writer
        self.h2 = None
        if protocol == 'h2':
            self.h2 = H2Connection()
            self.h2.initiate_connection()
            self.h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 262144})
            self.h2.increment_flow_control_window(262144 - 65535)
            self.writer.write(self.h2.data_to_send())

    @classmethod
    async def connect(cls, port, context, protocol):
        reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=context, server_hostname=HOST)
        negotiated = writer.get_extra_info('ssl_object').selected_alpn_protocol()
        require(negotiated == protocol, 'ALPN mismatch')
        return cls(reader, writer, protocol)

    async def request(self, kind):
        method, path, data = CASES[kind]
        status, body = await self.exchange(method, path, data)
        require(status == 200 and body == (data or b'lab response'), 'Unexpected status or body')

    async def exchange(self, method, path, data):
        if self.h2:
            return await self._h2(method, path, data)
        else:
            self.writer.write(method + b' ' + path + b' HTTP/1.1\r\nHost: ' + HOST.encode() +
                              b'\r\nContent-Type: application/json\r\nContent-Length: ' +
                              str(len(data)).encode() + b'\r\n\r\n' + data)
            await self.writer.drain()
            headers = await self.reader.readuntil(b'\r\n\r\n')
            status = int(headers.split()[1])
            lengths = [int(line.split(b':')[1]) for line in headers.split(b'\r\n')
                       if line.lower().startswith(b'content-length:')]
            require(len(lengths) == 1 and 0 <= lengths[0] <= 262144, 'Unexpected response framing')
            body = await self.reader.readexactly(lengths[0])
        return status, body

    async def _h2(self, method, path, data):
        c = self.h2
        sid = c.get_next_available_stream_id()
        c.send_headers(sid, [(b':method',method), (b':scheme',b'https'), (b':authority',HOST.encode()),
                             (b':path',path), (b'content-type',b'application/json'),
                             (b'content-length',str(len(data)).encode())], end_stream=not data)
        status, offset, body = None, 0, bytearray()
        while True:
            while offset < len(data) and c.local_flow_control_window(sid) > 0:
                size = min(c.local_flow_control_window(sid), c.max_outbound_frame_size, len(data)-offset)
                c.send_data(sid, data[offset:offset+size], end_stream=offset+size == len(data))
                offset += size
            self.writer.write(c.data_to_send())
            await self.writer.drain()
            packet = await self.reader.read(65536)
            require(packet, 'HTTP/2 peer disconnected')
            for event in c.receive_data(packet):
                if isinstance(event, ResponseReceived):
                    status = int(dict(event.headers)[b':status'])
                elif isinstance(event, DataReceived):
                    body.extend(event.data)
                    c.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    require(event.stream_id == sid, 'Wrong response stream')
                    self.writer.write(c.data_to_send())
                    return status, body
                elif isinstance(event, (StreamReset, ConnectionTerminated)):
                    raise RuntimeError('Unexpected HTTP/2 shutdown')


class ObservedGateway(Gateway):
    """Account for all requests including observations that rotate out of SQLite."""
    def reset(self):
        self.seen = self.gaps = self.matches = self.errors = self.lost = 0
        self.start_cpu = time.process_time()

    async def record_request(self, metadata):
        ok = await super().record_request(metadata)
        self.seen += 1
        self.gaps += bool(metadata['gaps'])
        self.matches += bool(metadata['matches'])
        self.errors += metadata['status'] != 200
        self.lost += not ok
        return ok

    def report(self):
        return dict(observed=self.seen, gaps=self.gaps, matches=self.matches, errors=self.errors,
                    lost=self.lost, cpu_seconds=time.process_time()-self.start_cpu,
                    connections=len(self.active), peak_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024)


async def commands(channel, gateway=None):
    loop = asyncio.get_running_loop()
    inbox = asyncio.Queue()
    loop.add_reader(channel.fileno(), lambda: inbox.put_nowait(channel.recv()))
    try:
        while True:
            command = await inbox.get()
            if command == 'stop':
                return
            if command == 'reset':
                gateway.reset()
            channel.send(gateway.trace() if command == 'trace' else gateway.report())
    finally:
        loop.remove_reader(channel.fileno())


async def serve_origin(channel, identity):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(identity)
    context.set_alpn_protocols(['http/1.1'])
    server = await asyncio.start_server(origin, '127.0.0.1', 0, ssl=context, backlog=256)
    async with server:
        channel.send(server.sockets[0].getsockname()[1])
        await commands(channel)


async def serve_gateway(channel, state, account, ca, enabled, shape):
    resource.setrlimit(resource.RLIMIT_AS, (shape.memory << 30,) * 2)
    with account.open() as inv:
        gw = ObservedGateway(state, inv, 'portal', ca, connections=shape.connections, session_requests=4096,
                             event_wal=True)
        if not enabled:
            # Baseline exists only in the private child process for this fixture.
            gw.monitor.inspect = lambda *a, **k: dict(mode='monitor', matches=[], inspection='skipped',
                                                       gaps=['baseline'])
        gw.reset()
        await gw.start()
        try:
            channel.send(gw.port)
            await commands(channel, gw)
        finally:
            await gw.close()


def worker(pipe, cpus, runner, args):
    if cpus:
        os.sched_setaffinity(0, cpus)
    try:
        asyncio.run(runner(pipe, *args))
    finally:
        pipe.close()


@contextmanager
def child(cpus, runner, *args):
    ctx = multiprocessing.get_context('spawn')
    channel, end = ctx.Pipe()
    task = ctx.Process(target=worker, args=(end, cpus, runner, args))
    task.start()
    end.close()
    try:
        require(channel.poll(30), 'Child startup timeout')
        yield channel, channel.recv()
    finally:
        with suppress(OSError):
            channel.send('stop')
        task.join(10)
        if task.is_alive():
            task.terminate()
            task.join(5)
        channel.close()
    require(task.exitcode == 0, 'Lab worker exited unexpectedly')


def ask(channel, command):
    channel.send(command)
    require(channel.poll(20), 'Gateway counters unavailable')
    return channel.recv()


def quantiles(samples):
    ordered = sorted(samples)
    return [round(ordered[math.ceil(p*len(samples))-1], 3) for p in (.50, .95, .99)]


async def traffic(clients, seconds, shape, *, trace=None):
    n = seconds*shape.rate
    loop = asyncio.get_running_loop()
    first = loop.time()+.05
    elapsed = {kind: [] for kind in CASES}
    late, completion = [], []
    async def lane(index, client):
        for seq in range(index, n, shape.connections):
            scheduled = first + seq/shape.rate
            await asyncio.sleep(max(0, scheduled-loop.time()))
            dispatch = loop.time()
            late.append(1000*(dispatch-scheduled))
            # Rotate the payload mix across connections while retaining 16/3/1 in each group.
            case = (seq + seq//shape.connections) % 20
            kind = 'read' if case < 16 else 'json' if case < 19 else 'upload'
            await asyncio.wait_for(client.request(kind), 10)
            finished = loop.time()
            if trace is not None:
                port = client.writer.get_extra_info('sockname')[1]
                trace.setdefault(port,[]).append((kind,scheduled,dispatch,finished))
            completion.append(finished)
            elapsed[kind].append(1000*(finished-scheduled))
    await asyncio.gather(*(lane(i, c) for i,c in enumerate(clients)))
    duration = max(seconds, max(completion)-first)
    return dict(seconds=seconds, requests=n, rate=round(n/duration, 3), elapsed=round(duration, 6),
                on_time=sum(t <= first+seconds for t in completion),
                start_lag_ms=quantiles(late), ms={k: quantiles(v) for k,v in elapsed.items()})


async def trial(port, ca, channel, protocol, enabled, warm, seconds, shape, *, connect=None):
    connect = connect or Client.connect
    context = ssl.create_default_context(cafile=ca)
    context.set_alpn_protocols([protocol])
    clients = []
    try:
        for _ in range(shape.connections//10):
            group = await asyncio.gather(*(connect(port, context, protocol) for _ in range(10)))
            clients.extend(group)
            await asyncio.gather(*(c.request('read') for c in group))
        await traffic(clients, warm, shape)
        # Wait for the final warm-up observation to commit before resetting counts.
        expected = shape.connections + shape.rate*warm
        for _ in range(50):
            if ask(channel, 'stats')['observed'] == expected:
                break
            await asyncio.sleep(.01)
        inventory = ask(channel, 'stats')
        require(inventory['observed'] == expected and not (inventory['errors'] or inventory['lost']
                or inventory['matches']) and inventory['gaps'] == (0 if enabled else expected),
                'Warm-up accounting mismatch')
        initial = ask(channel, 'reset')
        require(initial['connections'] == shape.connections, 'Connection target missed')
        trace = {} if initial.get('instrumented') else None
        result = await traffic(clients, seconds, shape, trace=trace)
        for _ in range(50):
            counts = ask(channel, 'stats')
            if counts['observed'] == result['requests']:
                break
            await asyncio.sleep(.01)
        require(counts['connections'] == shape.connections and counts['observed'] == result['requests'],
                'Missing connection or observation')
        require(not (counts['lost'] or counts['errors'] or counts['matches']), 'Gateway decision or audit error')
        require(counts['gaps'] == (0 if enabled else result['requests']), 'Wrong inspection coverage')
        cpu = 'cpu_pct_of_four' if shape == STANDARD else 'cpu_pct_of_two'
        counts[cpu] = round(counts['cpu_seconds'] * 100 / (shape.cpus * result['elapsed']), 2)
        if trace is not None:
            from capacity_tail import correlate
            counts['tail'] = correlate(trace,ask(channel,'trace'),result['requests'])
        return dict(result, **counts)
    finally:
        for c in clients:
            c.writer.close()
        await asyncio.gather(*(c.writer.wait_closed() for c in clients), return_exceptions=True)


def run(seconds, warm, repeats, shape=STANDARD):
    n = shape.cpus
    cpus = sorted(os.sched_getaffinity(0))
    require(len(cpus) >= n+2, 'Need separate CPUs for gateway, client and origin')
    sources = [Path(__file__), *sorted((ROOT/'pr0tect').glob('*.py')), ROOT/'requirements.txt',
               ROOT/'examples/portal-policy.json', ROOT/'examples/atlas.json', ROOT/'scripts/lab_support.py']
    hashes = {str(path.resolve().relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sources}
    print(json.dumps(dict(at=stamp(utcnow()), python=platform.python_version(), tls=ssl.OPENSSL_VERSION,
                          source_sha256=hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
                          gateway_cpus=cpus[:n], origin_cpu=cpus[n], client_cpus=cpus[n+1:],
                          address_space_gib=shape.memory, journal='WAL', synchronous='FULL', rules=RULE_DIGEST, warm=warm, offered=shape.rate)), flush=True)
    os.sched_setaffinity(0, cpus[n+1:])
    try:
        for protocol in ('http/1.1', 'h2'):
            for number in range(1, repeats+1):
                for enabled in ((False,True) if number%2 else (True,False)):
                    with tempfile.TemporaryDirectory() as temp:
                        state = Path(temp)/'pilot'
                        account = Account(state)
                        with account.open() as inv:
                            save(inv, profile(ORIGIN,8443))
                            tls = LabTLS(state,inv,'origin')
                            tls.refresh()
                        with child([cpus[n]], serve_origin, tls.live) as (_, origin_port):
                            with account.open() as inv:
                                save(inv, profile(HOST,origin_port))
                                policy = json.loads((ROOT/'examples/portal-policy.json').read_bytes())
                                policy['routes'].append(dict(path='/upload', methods=['POST'],
                                    max_bytes=262144, content_types=[], inspection_bytes=262144))
                                inv.save_policy(json.dumps(policy).encode(),0,'Capacity exercise')
                            with child(cpus[:n], serve_gateway, state, account, tls.public_root, enabled, shape) as (pipe, port):
                                result = asyncio.run(trial(port,tls.public_root,pipe,protocol,enabled,warm,seconds,shape))
                                print(json.dumps(dict(protocol=protocol,trial=number,inspection=enabled,**result)),flush=True)
    finally:
        os.sched_setaffinity(0, cpus)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--profile', choices=('smoke','small','short','full'),default='smoke')
    run(*{'smoke':(4,2,1),'small':(20,5,3,SMALL),'short':(30,10,3),'full':(900,300,3)}[parser.parse_args().profile])
