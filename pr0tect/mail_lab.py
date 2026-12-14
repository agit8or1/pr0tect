"""Disposable mail compatibility checks. No external destinations or mail storage."""
import asyncio
import imaplib
import poplib
import secrets
import smtplib
import ssl
import socket
import tempfile
from time import perf_counter

from .certificates import PEM, _issue, _read, _staged
from .profile import Invalid
from .relay import LOCAL, Relay
from .store import utcnow


def check(value):
    if not value:
        raise Invalid('Mail fixture did not match the expected exchange.')


def contexts():
    root = _read(_issue(utcnow(), 'Disposable mail issuer'))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    leaf = _issue(utcnow(), 'localhost', issuer=root, hostname='localhost')
    with tempfile.TemporaryDirectory() as directory, _staged(directory, leaf) as path:
        server.load_cert_chain(path)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=root[0].public_bytes(PEM).decode())
    return server, client


class Mailbox:
    """Bounded synthetic queue. Only counters and the age of the first entry survive DATA."""
    def __init__(self):
        self.depth = 0
        self.first = None

    def accept(self, now):
        if self.depth >= 8:
            return False
        if not self.depth:
            self.first = now
        self.depth += 1
        return True

    def drain(self):
        self.depth = 0
        self.first = None

    def health(self, now):
        age = 0 if self.first is None else max(0, now-self.first)
        return dict(depth=self.depth, stalled=age >= 60, full=self.depth >= 8)


async def line(reader):
    data = await reader.readuntil(b'\r\n')
    check(len(data) <= 1000)
    return data[:-2]


async def send(writer, value):
    writer.write(value+b'\r\n')
    await writer.drain()


async def smtp(reader, writer, server, queue):
    await send(writer,b'220 localhost synthetic')
    secure = False
    state = 'hello'
    for _ in range(24):
        cmd = (await line(reader)).upper()
        if cmd == b'QUIT':
            return await send(writer,b'221 bye')
        if cmd.startswith(b'EHLO '):
            state = 'mail' if secure else 'upgrade'
            reply = b'250 localhost' if secure else b'250-localhost\r\n250 STARTTLS'
        elif cmd == b'STARTTLS' and state == 'upgrade':
            await send(writer,b'220 ready')
            await writer.start_tls(server,ssl_handshake_timeout=3)
            secure = True
            state = 'hello'
            continue
        elif state == 'mail' and cmd == b'MAIL FROM:<FROM@LAB.TEST>':
            state,reply = 'recipient',b'250 sender'
        elif state == 'recipient' and cmd == b'RCPT TO:<TO@LAB.TEST>':
            state,reply = 'data',b'250 recipient'
        elif state == 'data' and cmd == b'DATA':
            await send(writer,b'354 end with dot')
            for _ in range(64):
                if await line(reader) == b'.':
                    break
            else:
                raise Invalid('Fixture message exceeds limit.')
            reply = b'250 queued' if queue.accept(perf_counter()) else b'452 full'
            state = 'mail'
        else:
            reply = b'503 sequence'
        await send(writer,reply)


async def mailbox(reader, writer, kind, token):
    # Fixed synthetic exchanges. No user-supplied mailbox, credentials or messages.
    if kind == 'imap':
        await send(writer,b'* OK local fixture')
        for request, response in [
            (b'CAPABILITY', b'* CAPABILITY IMAP4rev1\r\n'),
            (b'LOGIN fixture "'+token+b'"', b''),
            (b'EXAMINE INBOX', b'* 1 EXISTS\r\n'),
            (b'FETCH 1 (UID RFC822.SIZE)', b'* 1 FETCH (UID 7 RFC822.SIZE 42)\r\n'),
            (b'LOGOUT', b'* BYE done\r\n')]:
            tag,_,command = (await line(reader)).partition(b' ')
            check(tag.isalnum() and len(tag)<=24 and command == request)
            await send(writer,response+tag+b' OK done')
    else:
        await send(writer,b'+OK fixture')
        for request,response in [(b'USER fixture',b''),(b'PASS '+token,b''),
                                 (b'STAT',b'1 42'),(b'UIDL',b'list\r\n1 uid7\r\n.'),(b'QUIT',b'bye')]:
            check(await line(reader) == request)
            await send(writer,b'+OK '+response)


def client(kind, port, trust, token):
    # Force IPv4 loopback, but verify the certificate against its DNS identity.
    class LocalSMTP(smtplib.SMTP):
        def _get_socket(self, host, port, timeout):
            return super()._get_socket(LOCAL,port,timeout)

    class LocalTLS:
        def _create_socket(self, timeout):
            sock = socket.create_connection((LOCAL,port),timeout)
            return trust.wrap_socket(sock,server_hostname='localhost')

    class LocalIMAP(LocalTLS,imaplib.IMAP4_SSL):
        pass

    class LocalPOP(LocalTLS,poplib.POP3_SSL):
        pass

    if kind == 'smtp':
        with LocalSMTP('localhost',port,local_hostname='localhost',timeout=4) as c:
            check(c.ehlo()[0]==250 and c.has_extn('starttls'))
            check(c.mail('from@lab.test')[0]==503)
            c.starttls(context=trust)
            check(c.mail('from@lab.test')[0]==503)
            check(c.ehlo()[0]==250 and not c.has_extn('starttls'))
            check(c.rcpt('to@lab.test')[0]==503 and c.docmd('STARTTLS')[0]==503)
            check(c.sendmail('from@lab.test','to@lab.test',b'Subject: test\r\n\r\n.synthetic')=={})
            return dict(mode='STARTTLS',tls=c.sock.version(),sequence_refusals=4)
    start = perf_counter()
    if kind == 'imap':
        with LocalIMAP('localhost',port,ssl_context=trust,timeout=4) as c:
            check(c.login('fixture',token)[0]=='OK')
            logged = perf_counter()
            check(c.select('INBOX',readonly=True)==('OK',[b'1']))
            check(c.fetch('1','(UID RFC822.SIZE)')==('OK',[b'1 (UID 7 RFC822.SIZE 42)']))
            synced = perf_counter()
            tls = c.sock.version()
    else:
        c = LocalPOP('localhost',port,context=trust,timeout=4)
        try:
            c.user('fixture')
            c.pass_(token)
            logged = perf_counter()
            check(c.stat()==(1,42) and c.uidl()[1]==[b'1 uid7'])
            synced = perf_counter()
            tls = c.sock.version()
            c.quit()
        finally:
            c.close()
    return dict(mode='implicit TLS',tls=tls,login_ms=round((logged-start)*1000,3),
                sync_ms=round((synced-logged)*1000,3),items=1)


async def exercise(kind, server, trust, queue):
    token = secrets.token_hex(16)
    done = asyncio.get_running_loop().create_future()
    pending = set()
    async def handle(reader,writer):
        task = asyncio.current_task()
        pending.add(task)
        passed = False
        try:
            async with asyncio.timeout(6):
                if kind=='smtp':
                    await smtp(reader,writer,server,queue)
                else:
                    await mailbox(reader,writer,kind,token.encode())
                passed = True
        except (Invalid,OSError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            pending.discard(task)
            if not done.done():
                done.set_result(passed)
    origin = await asyncio.start_server(handle,LOCAL,0,limit=1024,
        **({} if kind=='smtp' else dict(ssl=server,ssl_handshake_timeout=3)))
    async with origin:
        relay = Relay('tcp',origin.sockets[0].getsockname()[1],allow=[LOCAL+'/32'],limit=1,idle=6)
        try:
            await relay.start()
            result = await asyncio.to_thread(client,kind,relay.port,trust,token)
            check(await asyncio.wait_for(done,3) and relay.stats['admitted']==1)
            return result
        finally:
            await relay.close()
            for task in list(pending):
                task.cancel()
            await asyncio.gather(*pending,return_exceptions=True)


async def demo():
    server,trust = contexts()
    queue = Mailbox()
    try:
        results = {kind:await exercise(kind,server,trust,queue) for kind in ('smtp','imap','pop3')}
    except (OSError,imaplib.IMAP4.error,poplib.error_proto,smtplib.SMTPException):
        raise Invalid('Mail compatibility check failed.') from None
    check(queue.depth==1 and not queue.health(perf_counter())['stalled'])
    check(queue.health(queue.first+61)['stalled'])
    queue.drain()
    check(queue.health(perf_counter())['depth']==0)
    return dict(passed=True,protocols=results,queue=['queued','simulated delay','drained'],
                visibility='connection metadata only')
