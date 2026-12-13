"""Local operator credentials. The database and its OS owner are trusted."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from getpass import getpass

from .profile import Invalid, identifier

DENIED = 'Authentication failed or temporarily locked.'
SCHEMA = """
CREATE TABLE operators (
    tenant TEXT NOT NULL REFERENCES workspace(tenant),
    name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
    salt BLOB NOT NULL, verifier BLOB NOT NULL, seed BLOB,
    last_step INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(tenant, name),
    CHECK ((role='admin' AND seed IS NOT NULL) OR (role='viewer' AND seed IS NULL))
);
"""


@dataclass(frozen=True)
class Login:
    tenant: str
    name: str
    password: str = field(repr=False)
    code: str = field(default='', repr=False)


def _now():
    return int(time.time())


def totp(seed, step):
    digest = hmac.digest(seed, step.to_bytes(8, 'big'), 'sha1')
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff
    return f'{value % 1000000:06d}'


def _derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3,
                          dklen=32, maxmem=64 * 1024**2)


def register(db, login, seed=None):
    identifier(login.name)
    if not 15 <= len(login.password) <= 256:
        raise Invalid('Use a unique passphrase of 15 to 256 characters.')
    salt = secrets.token_bytes(16)
    step = _now() // 30
    if seed is not None:
        if (len(seed) != 20 or not re.fullmatch('[0-9]{6}', login.code)
                or not hmac.compare_digest(totp(seed, step), login.code)):
            raise Invalid('Confirm enrollment with the current authenticator code.')
    db.execute("""INSERT INTO operators
        (tenant,name,role,salt,verifier,seed,last_step) VALUES (?,?,?,?,?,?,?)""",
               (identifier(login.tenant), login.name, 'admin' if seed else 'viewer',
                salt, _derive(login.password, salt), seed, step if seed else -1))


def authenticate(db, tenant, login):
    if not isinstance(login, Login) or login.tenant != tenant or not login.name:
        raise Invalid(DENIED)
    # Serializing the counter check prevents two simultaneous uses of one code.
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM operators WHERE tenant=? AND name=?',
                         (tenant, identifier(login.name))).fetchone()
        now = _now()
        if row and row['locked_until'] > now:
            raise Invalid(DENIED)
        candidate = _derive(login.password[:257], row['salt'] if row else bytes(16))
        ok = bool(row and row['enabled'] and hmac.compare_digest(candidate, row['verifier']))
        if row and row['role'] == 'admin':
            step = now // 30
            ok = (ok and step > row['last_step'] and bool(re.fullmatch('[0-9]{6}', login.code))
                  and hmac.compare_digest(totp(row['seed'], step), login.code))
        else:
            step = -1
        if ok:
            db.execute("""UPDATE operators SET failures=0, locked_until=0, last_step=?
                          WHERE tenant=? AND name=?""", (step, tenant, login.name))
        elif row:
            count = row['failures'] + 1
            db.execute('UPDATE operators SET failures=?, locked_until=? WHERE tenant=? AND name=?',
                       (count % 5, now + 60 if count >= 5 else 0, tenant, login.name))
    if not ok:
        raise Invalid(DENIED)
    return row['name']


def prompt(scope, *, new=False, admin=False):
    if not scope or scope.count('/') != 1:
        raise Invalid('Supply --as TENANT/USER before the command.')
    tenant, name = map(identifier, scope.split('/'))
    if not os.isatty(0):
        raise Invalid('Credentials require an interactive terminal.')
    password = getpass(f'Password for {tenant}/{name}: ')
    if new and password != getpass('Confirm password: '):
        raise Invalid('Passwords do not match.')
    seed = None
    if new and admin:
        seed = secrets.token_bytes(20)
        with open('/dev/tty', 'w', encoding='ascii') as terminal:
            print('Enroll this key in your authenticator (SHA1, 6 digits, 30 seconds).',
                  base64.b32encode(seed).decode(), file=terminal)
    code = getpass('Authenticator code (viewer presses Enter): ') if admin or not new else ''
    return Login(tenant, name, password, code), seed
