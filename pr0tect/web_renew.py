"""Stage an issuer-provided renewal for one saved private HTTPS listener."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from cryptography import x509

from .web_backup import read_file
from .web_services import contexts, validate_identity_upload


def stage(directory, identity, chain, key):
    if not re.fullmatch('[a-f0-9]{24}', identity):
        raise ValueError
    database = directory / 'routes.sqlite'
    for path, kind in ((directory, stat.S_ISDIR), (database, stat.S_ISREG)):
        info = path.lstat()
        if not kind(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError
    if directory.stat().st_mode & 0o077:
        raise ValueError
    cert = read_file(chain, 20000).decode('ascii')
    secret = read_file(key, 20000, private=True).decode('ascii')
    validate_identity_upload(cert, secret)
    with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=rw', uri=True)) as db, db:
        db.execute('PRAGMA secure_delete=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        row = db.execute('SELECT config FROM routes WHERE id=?', (identity,)).fetchone()
        if not row:
            raise ValueError
        cfg = json.loads(row[0])
        if cfg.get('protocol', 'https') != 'https':
            raise ValueError
        _, _, expiry = contexts(dict(cfg, cert=cert, key=secret))
        old = x509.load_pem_x509_certificate(cfg['cert'].encode())
        if expiry <= old.not_valid_after_utc:
            raise ValueError
        # Bind the staged identity to the observed route. A simultaneous
        # operator edit must never be overwritten by a stale issuer hook.
        changed = db.execute('INSERT INTO renewals (id, cert, secret) '
                             'SELECT id, ?, ? FROM routes WHERE id=? AND config=?',
                             (cert, secret, identity, row[0]))
        if changed.rowcount != 1:
            raise ValueError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('identity')
    parser.add_argument('chain', type=Path)
    parser.add_argument('key', type=Path)
    args = parser.parse_args()
    try:
        stage(args.directory, args.identity, args.chain, args.key)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, RecursionError):
        parser.exit(1, 'Renewal rejected. Check the route ID, file ownership, key permissions, '
                       'validity extension and pending renewals.\n')
    print('Renewal queued. Verify the new expiry and certificate after the gateway processes it.')


if __name__ == '__main__':
    main()
