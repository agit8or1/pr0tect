"""Authenticated private VM management. No wildcard binding or plaintext fallback."""
import asyncio
from contextlib import closing
import hashlib
import ipaddress
from pathlib import Path
import secrets
import ssl
import time
from urllib.parse import parse_qs

from . import access, operators
from .profile import Invalid
from .transport import Refused, values

PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
COOKIE = '__Host-pr0tect'
FORM = Path(__file__).with_name('ui') / 'login.html'


def configure(app, folder):
    address = ipaddress.IPv4Address((folder / 'address').read_text().strip())
    networks = tuple(ipaddress.IPv4Network(line) for line in (folder / 'clients').read_text().splitlines() if line)
    if not 1 <= len(networks) <= 32:
        raise Invalid('Select one to 32 management networks.')
    if not any(address in n for n in PRIVATE) or not all(any(net.subnet_of(n) for n in PRIVATE) for net in networks):
        raise Invalid('Use a private IPv4 management address and client network.')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(folder / 'dashboard.crt', folder / 'dashboard.key')
    app.address = str(address)
    app.clients = networks
    app.authorization = Sessions(Path.home() / 'operators.sqlite')
    app.tls_context = tls


def login_page(failed=False):
    error = '<p>Sign-in failed. Check your credentials or wait a minute before retrying.</p>' if failed else ''
    return 'text/html; charset=utf-8', FORM.read_text().replace('@@ERROR@@', error).encode()


def redirect(token):
    cookie = f'{COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={28800 if token else 0}'
    return 'text/plain', b'', 303, f'Location: /\r\nSet-Cookie: {cookie}\r\n'


class Sessions:
    def __init__(self, db):
        self.db = db
        self.sessions = {}
        self.lock = asyncio.Lock()
        self.attempts = []

    def verify(self, login):
        with closing(operators.connect(self.db)) as db:
            return access.authenticate(db, operators.TENANT, login)

    async def guard(self, message, peer):
        head = message.head
        now = time.monotonic()
        self.sessions = {key: item for key, item in self.sessions.items()
                         if now < min(item[2] + 28800, item[3] + 900)}
        tokens = [part.strip().split(b'=',1)[1] for value in values(head.headers,b'cookie')
                  for part in value.split(b';') if part.strip().startswith(COOKIE.encode()+b'=')]
        key = hashlib.sha256(tokens[0]).digest() if len(tokens) == 1 else None
        if head.target == b'/login' and head.method == b'POST':
            if (values(head.headers, b'content-type') != [b'application/x-www-form-urlencoded']
                    or len(message.body) > 4096):
                raise Refused(400)
            self.attempts = [t for t in self.attempts if t > now-60]
            if self.lock.locked() or len(self.attempts) >= 30:
                raise Refused(429)
            self.attempts.append(now)
            async with self.lock:
                try:
                    data = parse_qs(message.body.decode(), strict_parsing=True, max_num_fields=3)
                    login = access.Login(operators.TENANT, data['name'][0], data['password'][0], data['code'][0])
                    user = await asyncio.to_thread(self.verify, login)
                except (ValueError, KeyError):
                    print('Management sign-in denied', flush=True)
                    return login_page(True)
                self.sessions.pop(key, None)
                if len(self.sessions) >= 32:
                    del self.sessions[next(iter(self.sessions))]
                token = secrets.token_urlsafe(32)
                self.sessions[hashlib.sha256(token.encode()).digest()] = (user, peer, now, now)
                print('Management sign-in accepted', user, flush=True)
                return redirect(token)
        session = self.sessions.get(key)
        if session and session[1] == peer:
            user = session[0]
            with closing(operators.connect(self.db)) as db:
                enabled = db.execute("SELECT 1 FROM operators WHERE name=? AND tenant=? AND enabled=1 AND role='admin'",
                                     (user, operators.TENANT)).fetchone()
            if enabled:
                if head.method == b'POST' and head.target == b'/logout':
                    self.sessions.pop(key)
                    return redirect('')
                if head.target != b'/api/service/status':
                    self.sessions[key] = (*session[:3], now)
                return None
            self.sessions.pop(key)
        if head.method == b'GET' and head.target in (b'/', b'/login'):
            return login_page()
        raise Refused(401)
