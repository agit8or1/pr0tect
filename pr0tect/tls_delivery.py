"""Explicit, disposable certificate handoff for named loopback protocol fixtures."""
import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass,field
from datetime import timedelta
import ssl
import tempfile

from cryptography.hazmat.primitives.serialization import Encoding

from .certificates import _issue,_read,_staged,lab_name,PEM
from .coverage import fingerprint
from .profile import Invalid,identifier
from .relay import LOCAL,Relay
from .store import digest,stamp,utcnow

# These are supported handshake checks, not application coverage claims.
MODES = {'https':'direct','smtp':'starttls','imap':'pass-through','pop3':'pass-through'}
DIALOGUE = {
    'https':(b'',b'GET / HTTP/1.0\r\n\r\n',b'HTTP/1.0 204 No Content\r\n\r\n'),
    'smtp':(b'',b'EHLO lab.test\r\n',b'250 lab.test\r\n'),
    'imap':(b'* OK lab\r\n',b'a NOOP\r\n',b'a OK done\r\n'),
    'pop3':(b'+OK lab\r\n',b'QUIT\r\n',b'+OK bye\r\n'),
}


def require(ok):
    if not ok:
        raise Invalid('Protocol certificate check failed.')


def _context(root,bundle=None,*,server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=root.public_bytes(PEM).decode())
    if bundle:
        with tempfile.TemporaryDirectory() as folder, _staged(folder,bundle) as path:
            ctx.load_cert_chain(path)
    return ctx


def _leaf(bundle):
    return digest(_read(bundle)[0].public_bytes(Encoding.DER))


@dataclass(frozen=True)
class Handoff:
    server: ssl.SSLContext = field(repr=False)
    client: ssl.SSLContext = field(repr=False)
    host: str
    protocol: str
    server_pin: str
    client_pin: str


class Delivery:
    """One administrator, workspace, service revision, client and protocol per preview."""
    def __init__(self,inv,service,protocol,client):
        inv.require(admin=True)
        require(protocol in MODES)
        self.inv = inv
        self.service = identifier(service)
        self.protocol = protocol
        self.client = identifier(client)
        self._pending = None

    def _scope(self):
        self.inv.require(admin=True)
        record = self.inv.show(self.service)
        require(record['approved_sha256'] and record['profile'].get('hostname'))
        return dict(tenant=self.inv.tenant,operator=self.inv.user,service=self.service,
                    host=lab_name(record['profile']['hostname']),revision=record['revision'],
                    protocol=self.protocol,mode=MODES[self.protocol],client=self.client)

    def preview(self):
        scope = self._scope()
        now = utcnow()
        issuer = _read(_issue(now,'Temporary protocol lab'))
        server = _issue(now,scope['host'],issuer=issuer,hostname=scope['host'])
        client = _issue(now,self.client,issuer=issuer,hostname=self.client+'.test',client=True)
        expiry = now+timedelta(minutes=5)
        info = dict(scope,server_pin=_leaf(server),client_pin=_leaf(client),
                    root_pin=digest(issuer[0].public_bytes(Encoding.DER)),expires=stamp(expiry))
        contexts = Handoff(_context(issuer[0],server,server=True),_context(issuer[0],client),
                           scope['host'],self.protocol,_leaf(server),_leaf(client))
        self._pending = scope,expiry,fingerprint(info),contexts
        return dict(info,approval=fingerprint(info),verified=False)

    def release(self,approval):
        require(self._pending is not None)
        scope,expiry,expected,result = self._pending
        with self.inv._write():
            require(self._scope()==scope and approval==expected and utcnow()<expiry)
            self.inv._event(self.service,'lab_cert_handoff',dict(scope,approval=expected))
        self._pending = None
        return result


async def _send(writer,raw):
    writer.write(raw)
    await writer.drain()


async def _expect(reader,raw):
    require(await reader.readexactly(len(raw))==raw)


async def verify(item):
    """Require a verified peer certificate on both ends and a protocol round trip."""
    greeting,command,reply = DIALOGUE[item.protocol]
    mode = MODES[item.protocol]
    tasks = set()
    complete = asyncio.Event()
    ready = asyncio.Event()

    async def endpoint(reader,writer):
        task = asyncio.current_task()
        tasks.add(task)
        try:
            async with asyncio.timeout(4):
                if mode=='starttls':
                    await _send(writer,b'220 lab.test\r\n')
                    await _expect(reader,b'EHLO lab.test\r\n')
                    await _send(writer,b'250-lab.test\r\n250 STARTTLS\r\n')
                    await _expect(reader,b'STARTTLS\r\n')
                    await _send(writer,b'220 Ready\r\n')
                    await writer.start_tls(item.server,ssl_handshake_timeout=2)
                tls = writer.get_extra_info('ssl_object')
                ready.set()
                require(tls and digest(tls.getpeercert(binary_form=True))==item.client_pin)
                await _send(writer,greeting)
                await _expect(reader,command)
                await _send(writer,reply)
                complete.set()
        except (OSError,Invalid,asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            tasks.discard(task)

    try:
        async with asyncio.timeout(6), AsyncExitStack() as stack:
            options = {} if mode=='starttls' else dict(ssl=item.server,ssl_handshake_timeout=2)
            origin = await stack.enter_async_context(await asyncio.start_server(endpoint,LOCAL,0,**options))
            port = origin.sockets[0].getsockname()[1]
            if mode=='pass-through':
                relay = Relay('tcp',port,allow=[LOCAL],limit=1,idle=5)
                port = await relay.start()
                stack.push_async_callback(relay.close)
            opts = dict(ssl=item.client,server_hostname=item.host,ssl_handshake_timeout=2)
            reader,writer = await asyncio.open_connection(LOCAL,port,**({} if mode=='starttls' else opts))
            try:
                if mode=='starttls':
                    await _expect(reader,b'220 lab.test\r\n')
                    await _send(writer,b'EHLO lab.test\r\n')
                    await _expect(reader,b'250-lab.test\r\n250 STARTTLS\r\n')
                    await _send(writer,b'STARTTLS\r\n')
                    await _expect(reader,b'220 Ready\r\n')
                    await writer.start_tls(item.client,server_hostname=item.host,ssl_handshake_timeout=2)
                tls = writer.get_extra_info('ssl_object')
                await ready.wait()
                require(tls and digest(tls.getpeercert(binary_form=True))==item.server_pin)
                await _expect(reader,greeting)
                await _send(writer,command)
                await _expect(reader,reply)
                require(complete.is_set())
                return dict(protocol=item.protocol,mode=mode,tls=tls.version(),mutual=True,
                            verified=True,visibility='endpoint handshake only',scope='loopback')
            finally:
                writer.close()
                await writer.wait_closed()
    except (OSError,asyncio.IncompleteReadError):
        raise Invalid('Unverified protocol certificate path.') from None
    finally:
        for task in list(tasks):
            task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
