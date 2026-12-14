"""Tenant-local SQLite storage. Management operations require a named operator."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from . import access
from .policy import load_policy
from .profile import Invalid, identifier, load_profile, note, review

BASE = """
CREATE TABLE workspace (id INTEGER PRIMARY KEY CHECK(id=1), tenant TEXT NOT NULL UNIQUE);
CREATE TABLE revisions (
    tenant TEXT NOT NULL REFERENCES workspace(tenant), service TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0), saved_at TEXT NOT NULL,
    author TEXT NOT NULL, reason TEXT NOT NULL, document TEXT NOT NULL,
    PRIMARY KEY (tenant, service, revision)
);
"""
UPGRADE = access.SCHEMA + """
ALTER TABLE revisions ADD COLUMN approved_sha256 TEXT;
CREATE TABLE policies (
    tenant TEXT NOT NULL REFERENCES workspace(tenant), service TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0), saved_at TEXT NOT NULL,
    author TEXT NOT NULL, reason TEXT NOT NULL, document TEXT NOT NULL,
    PRIMARY KEY (tenant,service,revision)
);
CREATE TABLE review_keys (
    tenant TEXT PRIMARY KEY REFERENCES workspace(tenant), secret BLOB NOT NULL
);
CREATE TABLE jobs (
    tenant TEXT NOT NULL, service TEXT NOT NULL, revision INTEGER NOT NULL,
    job TEXT NOT NULL, author TEXT NOT NULL, completed TEXT,
    PRIMARY KEY (tenant,service,job),
    FOREIGN KEY(tenant,service,revision) REFERENCES revisions(tenant,service,revision),
    FOREIGN KEY(tenant,author) REFERENCES operators(tenant,name)
);
CREATE TABLE review_cache (
    tenant TEXT NOT NULL, service TEXT NOT NULL, job TEXT NOT NULL,
    result TEXT NOT NULL, signature TEXT NOT NULL,
    PRIMARY KEY (tenant,service,job),
    FOREIGN KEY(tenant,service,job) REFERENCES jobs(tenant,service,job)
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY, tenant TEXT NOT NULL REFERENCES workspace(tenant),
    service TEXT NOT NULL, at TEXT NOT NULL, kind TEXT NOT NULL, metadata TEXT NOT NULL
);
CREATE INDEX event_scope ON events(tenant,service,id);
PRAGMA user_version = 2;
"""


def utcnow():
    return datetime.now(timezone.utc)


def stamp(when):
    return when.isoformat(timespec='seconds').replace('+00:00', 'Z')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _private(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or (not directory and info.st_nlink != 1)):
        raise Invalid('Use a private workspace and files owned by the current OS account.')


@contextmanager
def _connection(directory):
    path = directory / 'inventory.sqlite3'
    _private(directory, True)
    _private(path)
    with closing(sqlite3.connect(path.absolute().as_uri() + '?mode=rw', uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA trusted_schema = OFF')
        db.execute('PRAGMA foreign_keys = ON')
        yield db


def initialize(directory, tenant, login, seed, *, upgrade=False, on_enroll=None):
    if not seed or identifier(tenant) != login.tenant:
        raise Invalid('A matching administrator enrollment is required.')
    if not upgrade:
        directory.mkdir(mode=0o700)
        (directory / 'inventory.sqlite3').touch(mode=0o600, exist_ok=False)
    try:
        with _connection(directory) as db, db:
            required = 1 if upgrade else 0
            if db.execute('PRAGMA user_version').fetchone()[0] != required:
                raise Invalid('Workspace version does not permit this operation.')
            # Run the entire migration and enrollment in one transaction.
            db.execute('BEGIN IMMEDIATE')
            for statement in (('' if upgrade else BASE) + UPGRADE).split(';'):
                if statement.strip():
                    db.execute(statement)
            if not upgrade:
                db.execute('INSERT INTO workspace VALUES (1, ?)', (tenant,))
            if not db.execute('SELECT 1 FROM workspace WHERE tenant=?', (tenant,)).fetchone():
                raise Invalid('Workspace scope mismatch.')
            access.register(db, login, seed)
            db.execute('INSERT INTO review_keys VALUES (?, ?)', (tenant, secrets.token_bytes(32)))
    except Exception:
        if not upgrade:
            (directory / 'inventory.sqlite3').unlink(missing_ok=True)
            directory.rmdir()
        raise
    if on_enroll:
        # The enrollment itself has already verified both factors. Do not replay its code.
        with _connection(directory) as db:
            return on_enroll(Inventory(db, tenant, login.name))


@contextmanager
def open_inventory(directory, login):
    with _connection(directory) as db:
        if db.execute('PRAGMA user_version').fetchone()[0] != 2:
            raise Invalid('Unsupported schema. Use upgrade for a private v1 lab workspace.')
        row = db.execute('SELECT tenant FROM workspace WHERE id=1').fetchone()
        if not row:
            raise Invalid('Missing workspace scope.')
        tenant = identifier(row['tenant'])
        user = access.authenticate(db, tenant, login)
        yield Inventory(db, tenant, user)


class Inventory:
    def __init__(self, db, tenant, user):
        self._db = db
        self._tenant = tenant
        self.user = user

    @property
    def tenant(self):
        return self._tenant

    def require(self, admin=False):
        row = self._db.execute('SELECT role FROM operators WHERE tenant=? AND name=? AND enabled=1',
                               (self.tenant, self.user)).fetchone()
        if not row or (admin and row['role'] != 'admin'):
            raise Invalid('Insufficient operator permissions.')

    @contextmanager
    def _write(self):
        with self._db:
            self._db.execute('BEGIN IMMEDIATE')
            self.require(admin=True)
            yield

    def add_viewer(self, login):
        with self._write():
            if login.tenant != self.tenant:
                raise Invalid('Viewer scope mismatch.')
            access.register(self._db, login)
        return {'tenant': self.tenant, 'viewer': login.name}

    def disable(self, name):
        with self._write():
            if self.user == name:
                raise Invalid('Cannot disable the current administrator.')
            changed = self._db.execute('UPDATE operators SET enabled=0 WHERE tenant=? AND name=?',
                                       (self.tenant, identifier(name)))
            if not changed.rowcount:
                raise Invalid('Unknown operator.')
        return {'tenant': self.tenant, 'disabled': name}

    def inspect(self, data):
        self.require(admin=True)
        now = utcnow()
        profile = load_profile(data, self.tenant, now)
        return dict(profile=profile, review=review(profile, now), sha256=digest(data))

    def apply(self, data, expected, reason, *, approved):
        profile = self.inspect(data)['profile']
        if approved != digest(data):
            raise Invalid('Snapshot approval does not match the submitted bytes.')
        return self._save(profile, expected, reason, approved)

    def save_policy(self, data, expected, reason):
        self.require(admin=True)
        return self._save(load_policy(data, self.tenant), expected, reason, None)

    def _save(self, document, expected, reason, approved):
        with self._write():
            revision = self._insert_revision(document, expected, reason, approved)
        return self.show(document['service'], revision, policy=approved is None)

    def _insert_revision(self, document, expected, reason, approved):
        """Append inside the caller's administrator transaction."""
        if not self._db.in_transaction:
            raise Invalid('Revision requires a transaction.')
        note(reason)
        service = document['service']
        policy = approved is None
        table = 'policies' if policy else 'revisions'
        if policy:
            self.show(service)
        current = self._db.execute(
            f'SELECT COALESCE(MAX(revision), 0) FROM {table} WHERE tenant=? AND service=?',
            (self.tenant, service)).fetchone()[0]
        if type(expected) is not int or expected != current:
            raise Invalid(f'Revision conflict. Read revision {current} before saving.')
        values = (self.tenant, service, current + 1, stamp(utcnow()), self.user, reason,
                  json.dumps(document, sort_keys=True))
        if policy:
            self._db.execute('INSERT INTO policies VALUES (?,?,?,?,?,?,?)', values)
        else:
            self._db.execute('INSERT INTO revisions VALUES (?,?,?,?,?,?,?,?)', (*values, approved))
        return current + 1

    @staticmethod
    def _metadata(row):
        return dict(revision=row['revision'], previous=row['revision'] - 1 or None,
                    saved_at=row['saved_at'], author=row['author'], reason=row['reason'])

    def _record(self, row, now, policy=False):
        doc = json.loads(row['document'])
        if doc['tenant'] != self.tenant or doc['service'] != row['service']:
            raise Invalid('Record scope mismatch.')
        if policy:
            return dict(policy=doc, **self._metadata(row))
        checked = review(doc, now)
        if not row['approved_sha256']:
            checked['issues'].append('Review and approve this legacy profile before use')
        return dict(profile=doc, review=checked, approved_sha256=row['approved_sha256'],
                    **self._metadata(row))

    def show(self, service, revision=None, *, policy=False):
        self.require()
        table = 'policies' if policy else 'revisions'
        query = f'SELECT * FROM {table} WHERE tenant=? AND service=?'
        args = [self.tenant, identifier(service)]
        if revision is not None:
            if type(revision) is not int or not 1 <= revision < 2**63:
                raise Invalid('Use a positive revision number within SQLite range.')
            query += ' AND revision=?'
            args.append(revision)
        row = self._db.execute(query + ' ORDER BY revision DESC LIMIT 1', args).fetchone()
        if row is None:
            raise Invalid('No matching revision in this workspace.')
        return self._record(row, utcnow(), policy)

    def history(self, service, *, policy=False):
        self.require()
        table = 'policies' if policy else 'revisions'
        rows = self._db.execute(
            f'SELECT revision, saved_at, author, reason FROM {table} '
            'WHERE tenant=? AND service=? ORDER BY revision DESC',
            (self.tenant, identifier(service)))
        entries = [self._metadata(row) for row in rows]
        if not entries:
            raise Invalid('No matching history in this workspace.')
        return dict(tenant=self.tenant, service=service, history=entries)

    def snapshot(self):
        self.require()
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

    def _event(self, service, kind, metadata, *, at=None):
        self._db.execute('INSERT INTO events(tenant,service,at,kind,metadata) VALUES(?,?,?,?,?)',
                         (self.tenant, identifier(service), at or stamp(utcnow()), identifier(kind),
                          json.dumps(metadata, sort_keys=True)))

    def events(self, service, *, workers_only=False):
        self.require()
        if type(workers_only) is not bool:
            raise Invalid('Choose an explicit event filter.')
        query = 'SELECT at,kind,metadata FROM events WHERE tenant=? AND service=?'
        if workers_only:
            query += " AND kind IN ('worker_exit','worker_recovered')"
        rows = self._db.execute(query + ' ORDER BY id DESC LIMIT 100',
                                (self.tenant, identifier(service)))
        return dict(tenant=self.tenant, service=service, events=[
            dict(at=r['at'], kind=r['kind'], metadata=json.loads(r['metadata'])) for r in rows])

    def queue_review(self, service):
        with self._write():
            revision = self.show(service)['revision']
            job = secrets.token_hex(16)
            self._db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,NULL)',
                             (self.tenant, service, revision, job, self.user))
            self._event(service, 'review_queued', {'job': job, 'revision': revision})
        return dict(tenant=self.tenant, service=service, job=job, revision=revision)

    def _mac(self, service, job, payload):
        key = self._db.execute('SELECT secret FROM review_keys WHERE tenant=?',
                               (self.tenant,)).fetchone()[0]
        scoped = json.dumps(['inventory-review-v1', self.tenant, service, job, payload]).encode()
        return hmac.digest(key, scoped, 'sha256').hex()

    def run_review(self, service, job):
        scope = (self.tenant, identifier(service), identifier(job))
        with self._write():
            row = self._db.execute("""
                SELECT j.revision FROM jobs j JOIN operators o
                ON o.tenant=j.tenant AND o.name=j.author
                WHERE j.tenant=? AND j.service=? AND j.job=? AND j.completed IS NULL
                AND o.enabled=1 AND o.role='admin'""", scope).fetchone()
            if not row:
                raise Invalid('Review job unavailable.')
            record = self.show(service)
            if row['revision'] != record['revision']:
                raise Invalid('Profile changed. Queue a new review.')
            when = stamp(utcnow())
            result = dict(tenant=self.tenant, service=service, revision=row['revision'],
                          job=job, reviewed_at=when, review=record['review'])
            payload = json.dumps(result, sort_keys=True)
            self._db.execute('INSERT INTO review_cache VALUES (?,?,?,?,?)',
                             (*scope, payload, self._mac(service, job, payload)))
            self._db.execute('UPDATE jobs SET completed=? WHERE tenant=? AND service=? AND job=?',
                             (when, *scope))
            self._event(service, 'review_complete', {'job': job, 'revision': row['revision']})
        return self.review_result(service, job)

    def review_result(self, service, job):
        self.require()
        row = self._db.execute(
            'SELECT * FROM review_cache WHERE tenant=? AND service=? AND job=?',
            (self.tenant, identifier(service), identifier(job))).fetchone()
        if not row or not hmac.compare_digest(
                self._mac(service, job, row['result']), row['signature']):
            raise Invalid('No authenticated review in this scope.')
        return dict(result=json.loads(row['result']), signature=row['signature'])
