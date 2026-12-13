"""Encrypted configuration backups. Restoration is always offline and inert."""
import asyncio
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import timedelta

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .coverage import fingerprint
from .evidence import encode
from .policy import load_policy
from .profile import Invalid, _utc, load_profile
from .store import stamp


class Recovery:
    def __init__(self, stage, keys, active, notices):
        self.stage, self.keys, self.active, self.notices = stage, keys, active, notices
        self.success = self.last = self.version = None
        self.history = []
        if notices.scope != stage.scope or active not in keys or len(keys[active]) != 32:
            raise Invalid('Recovery key and service scope are required.')

    def snapshot(self):
        s = self.stage
        inv = s.inv
        inv.require(admin=True)
        profile = inv.show(s.service)
        if not profile['approved_sha256']:
            raise Invalid('Approve the configuration first.')
        policy = inv.show(s.service, policy=True)
        authority = s.trust.current()
        version = fingerprint([profile, policy, authority, s.state.get('bundle'), self.active])
        return dict(version=version, scope=s.scope, at=stamp(s.clock()), profile=profile, policy=policy,
                    bundle=s.state.get('bundle'), authority=authority, root=s.trust.root)

    def seal(self):
        snapshot = self.snapshot()
        nonce = secrets.token_bytes(12)
        header = ['pr0tect-config-v1', *self.stage.scope, self.active]
        sealed = AESGCM(self.keys[self.active]).encrypt(nonce, encode(snapshot), encode(header))
        return encode(dict(header=header, nonce=nonce.hex(), sealed=sealed.hex()))

    def _open(self, raw):
        try:
            if not isinstance(raw, bytes) or len(raw) > 2*1024*1024:
                raise Invalid('Invalid recovery size.')
            obj = json.loads(raw)
            header = obj['header']
            if (header[:3] != ['pr0tect-config-v1', *self.stage.scope] or
                    len(header) != 4 or header[3] != self.active):
                raise Invalid('Unexpected backup scope or key.')
            plain = AESGCM(self.keys[self.active]).decrypt(bytes.fromhex(obj['nonce']),
                    bytes.fromhex(obj['sealed']), encode(header))
            item = json.loads(plain)
        except (ValueError, InvalidTag, TypeError, IndexError, KeyError, RecursionError):
            raise Invalid('Unreadable, obsolete or unauthenticated backup.') from None
        return item

    def restore(self, raw, destination):
        """Extract only configuration into a new isolated database. Never restore operator secrets."""
        start = time.perf_counter()
        s = self.stage
        s.inv.require(admin=True)
        try:
            item = self._open(raw)
            now = s.clock()
            age = (now-_utc(item['at'])).total_seconds()
            if age < 0 or tuple(item['scope']) != s.scope or item['root'] != s.trust.root:
                raise Invalid('Invalid recovery identity or time.')
            profile = load_profile(encode(item['profile']['profile']), s.scope[0], now)
            policy = load_policy(encode(item['policy']['policy']), s.scope[0])
            if any(d['service'] != s.service for d in (profile, policy)):
                raise Invalid('Backup service mismatch.')
            authority = s.trust.current()
            installed = s.inv._db.execute('SELECT 1 FROM revisions WHERE tenant=? AND service=? LIMIT 1',
                                          s.scope).fetchone()
            # A blank host has no independently approved local deployment. Treat every
            # recovered policy as stale, even with an otherwise current delegation.
            stale = (not installed or item['authority'] != authority or
                     item['version'] != self.snapshot()['version'])
            if item['bundle']:
                try:
                    token = s.trust.validate(item['bundle'], *s.scope, now)
                    stale = stale or not s.trust.active(token)
                except Invalid:
                    stale = True
            config = dict(tenant=s.scope[0], service=s.service, profile=profile, policy=policy,
                          root=s.trust.root, trust=authority, mode='inactive', stale=stale,
                          delivery=False, listeners=False)
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            try:
                with closing(sqlite3.connect(destination)) as db, db:
                    db.execute('CREATE TABLE recovered(config BLOB)')
                    db.execute('INSERT INTO recovered VALUES(?)', (encode(config),))
                with closing(sqlite3.connect(destination)) as db:
                    if (db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or
                            db.execute('SELECT config FROM recovered').fetchone()[0] != encode(config)):
                        raise Invalid('Restored configuration failed integrity checks.')
            except BaseException:
                os.unlink(destination)
                raise
        except (OSError, Invalid, sqlite3.Error):
            self.notices.observe('restore', 'failed')
            raise
        elapsed = time.perf_counter()-start
        self.success = stamp(now)
        self.history.append(dict(at=self.success, seconds=elapsed, age_seconds=age, stale=stale))
        self.history = self.history[-128:]
        self.notices.observe('restore', None)
        self.notices.observe('backup_age', age > 86400)
        self.notices.observe('obsolete_policy', stale)
        return config

    def cycle(self, folder):
        import tempfile
        snapshot = self.snapshot()
        now = self.stage.clock()
        if self.last and now-self.last < timedelta(days=1) and self.version == snapshot['version']:
            return None
        try:
            data = self.seal()
            name = folder / (fingerprint(data.hex()) + '.backup')
            with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            with tempfile.TemporaryDirectory() as tmp:
                self.restore(name.read_bytes(), os.path.join(tmp, 'restore.db'))
        except (OSError, sqlite3.Error, Invalid):
            self.notices.observe('backup', 'failed')
            raise
        self.notices.observe('backup', None)
        self.last, self.version = now, snapshot['version']
        return name

    async def watch(self, folder):
        while True:
            try:
                self.cycle(folder)
            except (OSError, sqlite3.Error, Invalid):
                self.notices.observe('backup', 'failed')
            await asyncio.sleep(60)
