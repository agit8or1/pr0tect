"""One operator-owned SQLite database per tenant. Each save appends a full revision."""
import json
import os
import pwd
import sqlite3
import stat
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from .profile import Invalid, identifier, load_profile, note, review

SCHEMA = """
CREATE TABLE workspace (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tenant TEXT NOT NULL UNIQUE
);
CREATE TABLE revisions (
    tenant TEXT NOT NULL REFERENCES workspace(tenant),
    service TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    saved_at TEXT NOT NULL,
    author TEXT NOT NULL,
    reason TEXT NOT NULL,
    document TEXT NOT NULL,
    PRIMARY KEY (tenant, service, revision)
);
PRAGMA user_version = 1;
"""


def utcnow():
    return datetime.now(timezone.utc)


def stamp(when):
    return when.isoformat(timespec='seconds').replace('+00:00', 'Z')


def initialize(directory, tenant):
    identifier(tenant)
    # Never adopt an existing directory or replace another tenant's data.
    directory.mkdir(mode=0o700)
    path = directory / 'inventory.sqlite3'
    path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        db.execute('INSERT INTO workspace VALUES (1, ?)', (tenant,))


@contextmanager
def open_inventory(directory):
    path = directory / 'inventory.sqlite3'
    for entry, kind in ((directory, stat.S_ISDIR), (path, stat.S_ISREG)):
        info = entry.lstat()
        if (not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or (entry == path and info.st_nlink != 1)):
            raise Invalid('Use a private directory and database owned by the current operator.')
    with closing(sqlite3.connect(path.absolute().as_uri() + '?mode=rw', uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA trusted_schema = OFF')
        db.execute('PRAGMA foreign_keys = ON')
        if db.execute('PRAGMA user_version').fetchone()[0] != 1:
            raise Invalid('Unsupported inventory schema.')
        row = db.execute('SELECT tenant FROM workspace WHERE id = 1').fetchone()
        if not row:
            raise Invalid('Missing workspace scope.')
        yield Inventory(db, identifier(row['tenant']))


class Inventory:
    def __init__(self, db, tenant):
        self._db = db
        self.tenant = tenant

    def apply(self, data, expected, reason):
        note(reason)
        profile = load_profile(data, self.tenant, utcnow())
        service = profile['service']
        uid = os.geteuid()
        author = f'{pwd.getpwuid(uid).pw_name} (uid {uid})'
        # Acquire the writer lock before comparing revisions. The audit fields
        # and profile share a single row, so neither can be saved on its own.
        with self._db:
            self._db.execute('BEGIN IMMEDIATE')
            current = self._db.execute(
                'SELECT COALESCE(MAX(revision), 0) FROM revisions WHERE tenant=? AND service=?',
                (self.tenant, service)).fetchone()[0]
            if type(expected) is not int or expected != current:
                raise Invalid(f'Revision conflict. Read revision {current} before saving.')
            self._db.execute(
                'INSERT INTO revisions (tenant, service, revision, saved_at, author, reason, document) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)',
                (self.tenant, service, current + 1, stamp(utcnow()), author, reason,
                 json.dumps(profile, sort_keys=True)))
        return self.show(service, current + 1)

    @staticmethod
    def _metadata(row):
        return dict(revision=row['revision'], previous=row['revision'] - 1 or None,
                    saved_at=row['saved_at'], author=row['author'], reason=row['reason'])

    def _record(self, row, now):
        profile = json.loads(row['document'])
        if profile['tenant'] != self.tenant or profile['service'] != row['service']:
            raise Invalid('Stored profile scope does not match the inventory.')
        return dict(profile=profile, review=review(profile, now), **self._metadata(row))

    def show(self, service, revision=None):
        query = 'SELECT * FROM revisions WHERE tenant=? AND service=?'
        args = [self.tenant, identifier(service)]
        if revision is not None:
            if type(revision) is not int or not 1 <= revision < 2**63:
                raise Invalid('Use a positive revision number within SQLite range.')
            query += ' AND revision=?'
            args.append(revision)
        row = self._db.execute(query + ' ORDER BY revision DESC LIMIT 1', args).fetchone()
        if row is None:
            raise Invalid('No matching service revision in this workspace.')
        return self._record(row, utcnow())

    def history(self, service):
        rows = self._db.execute(
            'SELECT revision, saved_at, author, reason FROM revisions '
            'WHERE tenant=? AND service=? ORDER BY revision DESC',
            (self.tenant, identifier(service)))
        entries = [self._metadata(row) for row in rows]
        if not entries:
            raise Invalid('No matching service in this workspace.')
        return dict(tenant=self.tenant, service=service, history=entries)

    def snapshot(self):
        now = utcnow()
        rows = self._db.execute("""
            SELECT r.* FROM revisions AS r JOIN (
                SELECT tenant, service, MAX(revision) AS revision
                FROM revisions WHERE tenant=? GROUP BY tenant, service
            ) AS latest USING (tenant, service, revision)
            ORDER BY service
        """, (self.tenant,))
        return dict(tenant=self.tenant, as_of=stamp(now),
                    services=[self._record(row, now) for row in rows])
