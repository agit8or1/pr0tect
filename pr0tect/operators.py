"""Private service administrator enrollment and revocation. Run as the service user."""
import base64
import getpass
from pathlib import Path
import secrets
import sqlite3
import sys
from contextlib import closing

from . import access
from .profile import Invalid, identifier

TENANT = 'management'


def connect(path):
    db = sqlite3.connect(path, timeout=3)
    db.row_factory = sqlite3.Row
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS workspace(tenant TEXT PRIMARY KEY)')
        db.execute("INSERT OR IGNORE INTO workspace VALUES(?)", (TENANT,))
        db.execute(access.SCHEMA.replace('CREATE TABLE operators', 'CREATE TABLE IF NOT EXISTS operators'))
        db.execute("CREATE TABLE IF NOT EXISTS setup(digest BLOB NOT NULL, expires INTEGER NOT NULL)")
    return db


def main():
    if sys.argv[1:] == ['url']:
        from .management import management_address
        print('https://'+management_address(Path('/etc/pr0tect'))+':8787/')
        return
    if len(sys.argv)==2 and sys.argv[1] in ('setup-link','backup','restore'):
        from .migration import run
        return run(sys.argv[1])
    if len(sys.argv) != 3 or sys.argv[1] not in ('add', 'disable'):
        raise Invalid('Use pr0tect-admin url, pr0tect-admin add NAME or pr0tect-admin disable NAME.')
    name = identifier(sys.argv[2])
    with closing(connect(Path.home() / 'operators.sqlite')) as db, db:
        if sys.argv[1] == 'disable':
            if not db.execute('UPDATE operators SET enabled=0 WHERE name=? AND enabled=1', (name,)).rowcount:
                raise Invalid('No enabled account with that name.')
            print('Disabled', name)
            return
        if db.execute('SELECT 1 FROM operators WHERE name=?', (name,)).fetchone():
            raise Invalid('That account already exists. Choose a new administrator name.')
        if not sys.stdin.isatty():
            raise Invalid('Open an interactive terminal to enroll.')
        password = getpass.getpass('New dashboard password (15 or more characters): ')
        if not 15 <= len(password) <= 256 or password != getpass.getpass('Repeat password: '):
            raise Invalid('Check the password length and confirmation.')
        seed = secrets.token_bytes(20)
        print('Add a time-based account to your authenticator app. SHA1, 6 digits, 30 seconds.')
        print('Private setup key for', name, base64.b32encode(seed).decode(), flush=True)
        code = getpass.getpass('Current six-digit code: ')
        access.register(db, access.Login(TENANT, name, password, code), seed)
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='gateway_roles'").fetchone():
            db.execute("INSERT OR REPLACE INTO gateway_roles VALUES(?,'platform','[]')",(name,))
    print('Administrator enrolled. Sign in with the NEXT authenticator code.')


if __name__ == '__main__':
    try:
        main()
    except Invalid as exc:
        sys.exit(str(exc))
