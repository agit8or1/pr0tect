"""Disposable HTTPS origin and end-to-end rehearsal. No external destinations."""
import asyncio
import http.client
import json
import secrets
import socket
import ssl
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path

from .access import Login, totp
from .certificates import LabTLS
from .gateway import Gateway
from .profile import Invalid
from .store import digest, initialize, stamp, utcnow

ROOT = Path(__file__).resolve().parents[1]
HOST = 'portal.atlas.example'
ORIGIN = 'origin.atlas.example'


def profile(host, port):
    now = utcnow()
    data = json.loads((ROOT / 'examples/atlas.json').read_bytes())
    data.update(service='origin' if host == ORIGIN else 'portal',
                hostname=host, upstream=f'https://{ORIGIN}:{port}', reviewed_on=now.date().isoformat())
    data['listeners'][0]['host'] = host
    data['listeners'][1]['port'] = port
    data['observations'][0].update(observed_at=stamp(now), ecosystem='Go',
                                   package='example.org/atlas/portal')
    return json.dumps(data).encode()


async def echo(reader, writer):
    """A small synthetic HTTP fixture behind the gateway, never a public server."""
    try:
        headers = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 3)
        lines = headers.split(b'\r\n')
        method, target, _ = lines[0].split()
        size = next((int(line.split(b':', 1)[1]) for line in lines
                     if line.lower().startswith(b'content-length:')), 0)
        if not 0 <= size <= 1048576:
            return
        body = await asyncio.wait_for(reader.readexactly(size), 3)
        status, extra = b'200 OK', b''
        if target == b'/_pr0tect_lab/ready':
            body = b'web-workflows-v1'
        if target == b'/_pr0tect_lab/auth':
            status, extra = b'401 Unauthorized', b'WWW-Authenticate: Bearer realm="lab"\r\n'
        if target == b'/_pr0tect_lab/delay':
            await asyncio.sleep(1)
        if target in (b'/redirect', b'/_pr0tect_lab/redirect'):
            status, extra = b'302 Found', b'Location: /preview\r\n'
        if target in (b'/cookies', b'/_pr0tect_lab/cookies'):
            extra = b'Set-Cookie: a=1; HttpOnly\r\nSet-Cookie: b=2; Secure\r\n'
        if target == b'/delayed':
            await asyncio.sleep(.08)
        if target == b'/headers':
            body = b'\n'.join(lines[1:])
        if not body:
            body = b'lab response'
        writer.write(b'HTTP/1.1 ' + status + b'\r\n' + extra + b'Connection: close\r\n'
                     + b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n')
        if method != b'HEAD':
            writer.write(body)
        await writer.drain()
    except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()


@asynccontextmanager
async def rehearsal(state, inventory):
    data = profile(ORIGIN, 8443)
    inventory.apply(data, 0, 'Synthetic origin', approved=digest(data))
    origin = LabTLS(state, inventory, 'origin')
    origin.refresh()
    server = await asyncio.start_server(echo, '127.0.0.1', 0, ssl=origin.context, ssl_handshake_timeout=3)
    async with server:
        port = server.sockets[0].getsockname()[1]
        data = profile(HOST, port)
        inventory.apply(data, 0, 'Synthetic portal', approved=digest(data))
        inventory.save_policy((ROOT / 'examples/portal-policy.json').read_bytes(), 0, 'Lab API routes')
        gateway = Gateway(state, inventory, 'portal', origin.public_root)
        await gateway.start()
        try:
            yield gateway
        finally:
            await gateway.close()


def request(port, trust, method, path, body=None, headers=None, host=HOST, *, orderly=False):
    """Use an independent HTTP client. The connection always goes to loopback."""
    client = http.client.HTTPSConnection(host, port, timeout=4)
    context = ssl.create_default_context(cafile=trust)
    with socket.create_connection(('127.0.0.1', port), timeout=4) as raw:
        client.sock = context.wrap_socket(raw, server_hostname=host)
        try:
            client.request(method, path, body=body, headers=headers or {})
            # HTTPConnection.getresponse closes a Connection: close socket before
            # callers can return TLS close_notify. Keep ownership for relay tests.
            if orderly:
                response = http.client.HTTPResponse(client.sock,method=method)
            else:
                response = client.getresponse()
            with response:
                if orderly:
                    response.begin()
                payload = response.read(4 * 1024 * 1024 + 1)
                if len(payload) > 4 * 1024 * 1024:
                    raise Invalid('Lab response exceeded the transport budget.')
                if orderly:
                    client.sock.unwrap().close()
                return response.status, response.getheaders(), payload
        finally:
            client.close()


async def exercise(state, inventory):
    async with rehearsal(state, inventory) as gateway:
        async def call(method, path, body=None, headers=None):
            return await asyncio.to_thread(request, gateway.port, gateway.tls.public_root,
                                           method, path, body, headers)

        valid = await call('GET', '/preview')
        observed = await call('POST', '/preview', b'example')
        unknown = await call('GET', '/', headers={'Host': 'other.example'})
        events = inventory.events('portal')['events']
        decisions = [e['metadata'] for e in reversed(events) if e['kind'] == 'request']
        if (valid[0] != 200 or observed[0] != 200 or observed[2] != b'example' or unknown[0] != 421
                or len(decisions) != 3 or decisions[0]['matches']
                or decisions[1]['matches'] != ['WEB-001', 'WEB-002']):
            raise Invalid('Gateway rehearsal did not meet the expected results.')
        return dict(tenant=inventory.tenant, service='portal', mode='monitor', decisions=decisions)


def demo():
    with tempfile.TemporaryDirectory() as folder:
        state = Path(folder) / 'lab'
        seed = secrets.token_bytes(20)
        login = Login('atlas', 'demo', secrets.token_hex(24), totp(seed, int(time.time()) // 30))
        return initialize(state, 'atlas', login, seed,
                          on_enroll=lambda inventory: asyncio.run(exercise(state, inventory)))
