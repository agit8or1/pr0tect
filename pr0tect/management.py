"""Authenticated private VM management. No wildcard binding or plaintext fallback."""
import asyncio
from contextlib import closing
import hashlib
import hmac
import json
from .team import Team
from .admin_security import Security, LIMIT
from .profile import _unique
import ipaddress
from pathlib import Path
import secrets
import ssl
import time
from urllib.parse import parse_qs

from . import access, operators, enrollment
from .profile import Invalid
from .transport import Refused, values

PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
COOKIE = '__Host-pr0tect'
FORM = Path(__file__).with_name('ui') / 'login.html'


def management_address(folder):
    try:
        address = ipaddress.IPv4Address((folder / 'address').read_text(encoding='ascii').strip())
    except (OSError, ValueError):
        raise Invalid('Check the installed management address in /etc/pr0tect/address.') from None
    if not any(address in n for n in PRIVATE):
        raise Invalid('Use a private IPv4 management address.')
    return str(address)


def configure(app, folder):
    address = management_address(folder)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(folder / 'dashboard.crt', folder / 'dashboard.key')
    app.address = address
    app.authorization = Sessions(Path.home() / 'operators.sqlite')
    app.authorization.security = Security(Path.home() / 'security.json', folder / 'geoip.csv')
    app.authorization.csrf = app.token
    app.tls_context = tls


def login_page(failed=False):
    error = '<p role="alert">Sign-in failed. Check your username and password. Use a fresh authenticator code. After repeated failures, wait a minute before retrying.</p>' if failed else ''
    return 'text/html; charset=utf-8', FORM.read_text().replace('@@ERROR@@', error).encode()


def redirect(token):
    cookie = f'{COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={28800 if token else 0}'
    return 'text/plain', b'', 303, f'Location: /\r\nSet-Cookie: {cookie}\r\n'


class Sessions:
    def __init__(self, db):
        self.db = db
        self.sessions = {}
        self.enrollment = enrollment.Enrollment()
        self.team = Team()
        self.lock = asyncio.Lock()
        self.attempts = []
        self.security = None
        self.csrf = None
        self.history = None

    def verify(self, login):
        with closing(operators.connect(self.db)) as db:
            return access.authenticate(db, operators.TENANT, login)

    async def guard(self, message, peer):
        head = message.head
        security = self.security
        if security.policy.decision(peer):
            security.denied += 1
            raise Refused(403)
        now = time.monotonic()
        self.sessions = {key: item for key, item in self.sessions.items()
                         if now < min(item[2] + 28800, item[3] + security.policy.config["idle"]*60)}
        tokens = [part.strip().split(b'=',1)[1] for value in values(head.headers,b'cookie')
                  for part in value.split(b';') if part.strip().startswith(COOKIE.encode()+b'=')]
        key = hashlib.sha256(tokens[0]).digest() if len(tokens) == 1 else None
        if head.target == b'/invite' and head.method == b'GET':
            from .team import form
            return form()
        if head.target == b'/setup' and head.method == b'GET':
            with closing(operators.connect(self.db)) as db:
                if not enrollment.occupied(db):
                    return enrollment.page()
            return 'text/html; charset=utf-8', (b'<title>Setup complete</title><h1>Setup complete</h1>'
                b'<p>An account already exists. This link cannot reset it.</p><a href="/">Open dashboard</a>')
        if head.target in (b'/login', b'/setup/start', b'/setup/finish', b'/invite/start', b'/invite/finish') and head.method == b'POST':
            if (values(head.headers, b'content-type') != [b'application/x-www-form-urlencoded']
                    or len(message.body) > 8192):
                raise Refused(400)
            self.attempts = [t for t in self.attempts if t > now-60]
            if self.lock.locked() or len(self.attempts) >= 30:
                raise Refused(429)
            self.attempts.append(now)
            async with self.lock:
                if head.target != b'/login':
                    flow = self.team if head.target.startswith(b'/invite/') else self.enrollment
                    user = await asyncio.to_thread(flow.submit, self.db, head.target, message.body, peer)
                    if not isinstance(user, str):
                        return user
                else:
                    # A login form left open across an upgrade must not trap a new user.
                    with closing(operators.connect(self.db)) as db:
                        if not enrollment.occupied(db):
                            return enrollment.page()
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
                if self.history:
                    self.history.record(user,'Sign in' if head.target==b'/login' else 'Enrollment')
                print('Management sign-in accepted', user, flush=True)
                return redirect(token)
        session = self.sessions.get(key)
        if session and session[1] == peer:
            user = session[0]
            with closing(operators.connect(self.db)) as db:
                enabled = db.execute("SELECT 1 FROM operators WHERE name=? AND tenant=? AND enabled=1 AND role='admin'",
                                     (user, operators.TENANT)).fetchone()
            if enabled:
                if head.method == b'GET' and head.target == b'/login':
                    return 'text/plain', b'', 303, 'Location: /\r\n'
                if head.method == b'POST' and head.target == b'/logout':
                    self.sessions.pop(key)
                    if self.history:
                        self.history.record(user,'Sign out')
                    return redirect('')
                if head.target not in (b'/api/service/status', b'/api/live/status', b'/api/live/events', b'/api/state',
                                        b'/api/software/progress', b'/api/intelligence/status', b'/api/security/activity'):
                    self.sessions[key] = (*session[:3], now)
                message.operator = user
                if head.target.startswith((b'/api/software/', b'/api/live/')):
                    message.session_key = key
                if head.target.startswith(b'/api/security/'):
                    if (head.target!=b'/api/security/activity' and hasattr(self,'customers')
                            and self.customers.account(user)[0]!='platform'):
                        raise Refused(403)
                    return self.controls(message, peer, key, user)
                return None
            self.sessions.pop(key)
        if head.method == b'GET' and head.target in (b'/', b'/login'):
            with closing(operators.connect(self.db)) as db:
                if not enrollment.occupied(db):
                    return enrollment.page()
            return login_page()
        raise Refused(401)


    def controls(self, message, peer, key, user):
        head = message.head
        tokens = values(head.headers,b'x-pr0tect-session')
        if (head.method != b'POST' or len(tokens)!=1 or not hmac.compare_digest(tokens[0],self.csrf.encode())
                or values(head.headers,b'content-type') != [b'application/json']):
            raise Refused(403)
        if len(message.body)>LIMIT:
            raise Refused(413)
        security = self.security
        try:
            data = json.loads(message.body,object_pairs_hook=_unique)
            if head.target == b'/api/security/activity' and data == {}:
                if key in self.sessions:
                    self.sessions[key] = (*self.sessions[key][:3], time.monotonic())
                return 'application/json', b'{}'
            if head.target == b'/api/security/save':
                security.apply(data,peer)
                if self.history:
                    self.history.record(user,'Admin security policy')
                print('Management policy updated by',user,flush=True)
            elif head.target == b'/api/security/revoke' and data == {}:
                self.sessions = {key:self.sessions[key]}
                if self.history:
                    self.history.record(user,'Revoke other sessions')
                print('Other sessions revoked by',user,flush=True)
            elif head.target != b'/api/security/status' or data != {}:
                raise Refused(400)
            policy = security.policy
            result = dict(config=policy.config,revision=policy.revision,entries=policy.entries,
                          sessions=len(self.sessions),denied=security.denied,operator=user)
        except Invalid as exc:
            result = dict(error=str(exc))
        except (ValueError,RecursionError):
            raise Refused(400) from None
        return 'application/json', json.dumps(result).encode()
