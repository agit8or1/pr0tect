"""Tenant-scoped decoy records, bounded retention and authenticated evidence exports."""
from collections import Counter
from datetime import timedelta
import hmac
import json
import os
import secrets

from .profile import Invalid, _unique
from .store import digest, stamp, utcnow

KEEP = 500
DAYS = 7
MAX_EXPORT = 1024 * 1024
METHODS = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'other'}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


class Evidence:
    def __init__(self, inventory, service):
        inventory.require(admin=True)
        self.inventory = inventory
        self.scope = (inventory.tenant, service)
        self.revision = inventory.show(service)['revision']
        self.db = inventory._db
        secret = self.db.execute('SELECT secret FROM review_keys WHERE tenant=?',
                                 (inventory.tenant,)).fetchone()[0]
        self.key = hmac.digest(secret, encode(['honeypot-v1', *self.scope]), 'sha256')

    def _tag(self, label, value):
        return hmac.digest(self.key, encode([label, value]), 'sha256').hex()

    def _purge(self):
        cutoff = stamp(utcnow() - timedelta(days=DAYS))
        self.db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='decoy'
                           AND at<?""", (*self.scope, cutoff))
        self.db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='decoy'
                           AND id <= (SELECT id FROM events WHERE tenant=? AND service=? AND kind='decoy'
                                      ORDER BY id DESC LIMIT 1 OFFSET ?)""", (*self.scope, *self.scope, KEEP))

    def capture(self, peer, message, status, lost=0):
        # Do not retain the raw target, headers, peer IP, request body or query.
        at = stamp(utcnow())
        method, shape, size = 'other', 'incomplete', 0
        if message is not None:
            head, size = message.head, len(message.body)
            method = head.method.decode('ascii', 'ignore')
            if method not in METHODS:
                method = 'other'
            path = head.target.partition(b'?')[0]
            shape = 'root' if path == b'/' else 'nested' if b'/' in path[1:] else 'single'
        item = dict(id=secrets.token_hex(12), at=at, profile_revision=self.revision,
                    source=self._tag('peer', [at[:10], peer])[:24], status=status,
                    method=method, path_class=shape, body_bytes=size if message else None,
                    lost_before=lost)
        entry = dict(item=item, tag=self._tag('entry', item))
        with self.inventory._write():
            self.inventory._event(self.scope[1], 'decoy', entry)
            self._purge()
        return item

    def entries(self):
        with self.inventory._write():
            self._purge()
            rows = self.db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                                      AND kind='decoy' ORDER BY id""", self.scope).fetchall()
        result = []
        for row in rows:
            try:
                record = json.loads(row[0], object_pairs_hook=_unique)
                item = record['item']
                if not hmac.compare_digest(record['tag'], self._tag('entry', item)):
                    raise Invalid('Invalid evidence signature.')
            except (KeyError, TypeError, ValueError) as exc:
                raise Invalid('Stored evidence failed integrity verification.') from exc
            result.append(item)
        return result

    def summary(self):
        items = self.entries()
        return dict(count=len(items), sources=len({i['source'] for i in items}),
                    retention_days=DAYS, limit=KEEP, recent=items[-25:][::-1],
                    report=self.aggregate(items))

    @staticmethod
    def aggregate(items):
        """A fixed field allowlist. Never forward identifiers, dates or free text."""
        return dict(schema='pr0tect-counts-v1', observations=len(items),
                    methods=dict(sorted(Counter(i['method'] for i in items).items())),
                    incomplete=sum(i['path_class'] == 'incomplete' for i in items))

    def audit(self, action, sha256):
        with self.inventory._write():
            self.inventory._event(self.scope[1], action, dict(operator=self.inventory.user, sha256=sha256))

    def export(self):
        items = self.entries()
        manifest = dict(schema='pr0tect-evidence-v1', tenant=self.scope[0], service=self.scope[1],
                        exported_at=stamp(utcnow()), exported_by=self.inventory.user,
                        retention_days=DAYS, limit=KEEP, entries=items)
        checksum = digest(encode(manifest))
        envelope = dict(manifest=manifest, sha256=checksum, tag=self._tag('manifest', manifest))
        self.audit('evidence_export', checksum)
        return envelope

    def save(self, path):
        envelope = self.export()
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(encode(envelope) + b'\n')
        return dict(sha256=envelope['sha256'], records=len(envelope['manifest']['entries']))

    def verify(self, payload):
        self.inventory.require(admin=True)
        try:
            if len(payload) > MAX_EXPORT:
                raise ValueError
            packet = json.loads(payload, object_pairs_hook=_unique)
            manifest = packet['manifest']
            checksum = digest(encode(manifest))
            if (set(packet) != {'manifest', 'tag', 'sha256'}
                    or (manifest['tenant'], manifest['service']) != self.scope
                    or manifest['schema'] != 'pr0tect-evidence-v1'
                    or not hmac.compare_digest(checksum, packet['sha256'])
                    or not hmac.compare_digest(self._tag('manifest', manifest), packet['tag'])):
                raise ValueError
        except (TypeError, ValueError, KeyError, RecursionError) as exc:
            raise Invalid('The evidence bundle failed scope or integrity checks.') from exc
        return dict(verified=True, sha256=checksum, records=len(manifest['entries']))
