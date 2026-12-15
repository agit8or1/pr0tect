"""Encrypted live HTTPS route backups. Restore only into a new offline directory."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .profile import _unique
from .web_services import validate, web_rules

MAGIC = b'pr0tect-web-routes-v1\0'
LIMIT = 4 * 1024 * 1024


def read_file(path, limit, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > limit or
                (private and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise ValueError
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError
        return data


def write_new(path, data):
    # Link only complete files into place. Never truncate an existing path.
    with tempfile.NamedTemporaryFile(dir=path.parent) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, path)


def cipher(path):
    key = read_file(path, 32, private=True)
    if len(key) != 32:
        raise ValueError
    return AESGCM(key)


def check_rows(rows):
    if type(rows) is not list or len(rows) > 16:
        raise ValueError
    seen = set()
    for identity, raw in rows:
        if (type(identity) is not str or not re.fullmatch('[a-f0-9]{24}', identity)
                or identity in seen or type(raw) is not str):
            raise ValueError
        seen.add(identity)
        cfg = json.loads(raw, object_pairs_hook=_unique)
        # No gateway address is assigned offline. Startup checks it again
        # against the actual machine and validates certificate lifetimes.
        validate(cfg, None)
        web_rules(cfg.get('rules', []))


def save(source, key, archive):
    database = source / 'routes.sqlite'
    if database.is_symlink() or not database.is_file():
        raise ValueError
    with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, LIMIT)
        rows = db.execute('SELECT id,config FROM routes ORDER BY id LIMIT 17').fetchall()
    check_rows(rows)
    data = json.dumps(rows, separators=(',', ':')).encode()
    if len(data) > LIMIT:
        raise ValueError
    nonce = secrets.token_bytes(12)
    sealed = cipher(key).encrypt(nonce, data, MAGIC)
    write_new(archive, MAGIC + nonce + sealed)
    return len(rows)


def restore(archive, key, destination):
    blob = read_file(archive, LIMIT + len(MAGIC) + 28)
    if not blob.startswith(MAGIC):
        raise ValueError
    payload = blob[len(MAGIC):]
    data = cipher(key).decrypt(payload[:12], payload[12:], MAGIC)
    rows = json.loads(data)
    check_rows(rows)
    destination.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=destination) as folder:
        path = Path(folder) / 'restore.sqlite'
        with closing(sqlite3.connect(path)) as db, db:
            os.chmod(path, 0o600)
            db.execute('CREATE TABLE routes (id TEXT PRIMARY KEY, config TEXT NOT NULL)')
            db.executemany('INSERT INTO routes VALUES (?,?)', rows)
            if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                raise ValueError
        os.link(path, destination / 'routes.sqlite')
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('keygen').add_argument('key', type=Path)
    for action in ('save', 'restore'):
        command = sub.add_parser(action)
        command.add_argument('key', type=Path)
        command.add_argument('archive', type=Path)
        command.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'keygen':
            write_new(args.key, AESGCM.generate_key(bit_length=256))
            print('Private backup key created. Store it separately from the archives.')
        elif args.command == 'save':
            count = save(args.directory, args.key, args.archive)
            print(f'Encrypted {count} HTTPS routes.')
        else:
            count = restore(args.archive, args.key, args.directory)
            print(f'Restored {count} HTTPS routes offline. No listeners started.')
    except (InvalidTag, OSError, sqlite3.Error, ValueError, TypeError, RecursionError, OverflowError):
        parser.exit(1, 'Backup operation failed. Check key permissions, archive integrity, settings and output paths.\n')


if __name__ == '__main__':
    main()
