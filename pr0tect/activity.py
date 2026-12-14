"""Bounded local observations. Only hourly aggregate counts are checkpointed."""
import asyncio
from contextlib import closing
import sqlite3
from collections import Counter, deque
import json
import os
from pathlib import Path
import tempfile
import time

KEYS = {'forwarded', 'blocked', 'errors', 'waf'}


class Activity:
    def __init__(self, folder):
        self.path = folder / 'traffic.hours'
        self.events = deque(maxlen=1000)
        self.hours = {}
        self.dirty = False
        self.warning = ''
        self.lock = asyncio.Lock()
        try:
            if self.path.is_symlink() or self.path.stat().st_size > 8192:
                raise ValueError
            hours = json.loads(self.path.read_bytes())
            if not isinstance(hours, dict) or len(hours) > 24:
                raise ValueError
            for key, values in hours.items():
                if (not key.isdecimal() or not isinstance(values, dict) or set(values)-KEYS
                        or any(type(n) is not int or n < 0 for n in values.values())):
                    raise ValueError
            self.hours = {int(k):Counter(v) for k,v in hours.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError):
            self.warning = 'Could not read saved traffic totals.'

    def record(self, c, instance, peer, result, reason, status=0):
        now = int(time.time())
        hour = now // 3600
        if hour not in self.hours:
            self.prune(hour)
        bucket = self.hours.setdefault(hour, Counter())
        bucket[result] += 1
        if reason == 'WAF':
            bucket['waf'] += 1
        self.events.appendleft(dict(time=now, instance=instance, service=c['name'], kind=c['kind'], client=peer,
                                    result=result, reason=reason, status=status))
        self.dirty = True

    def prune(self, hour):
        self.hours = {k:v for k,v in self.hours.items() if hour-24 < k <= hour}

    def summary(self):
        hour = int(time.time()) // 3600
        self.prune(hour)
        return dict(hours=[dict(hour=k, **self.hours.get(k, {})) for k in range(hour-23, hour+1)],
                    warning=self.warning)

    def _write(self, raw):
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as f:
            try:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
                os.replace(f.name, self.path)
            finally:
                Path(f.name).unlink(missing_ok=True)

    async def flush(self):
        async with self.lock:
            if not self.dirty:
                return
            self.dirty = False
            try:
                await asyncio.to_thread(self._write, json.dumps(self.hours).encode())
                self.warning = ''
            except OSError:
                self.warning = 'Traffic totals could not be saved. Check disk space and permissions.'
                self.dirty = True


class AdminHistory:
    """Record only named operations, never request bodies, client IPs or review tokens."""
    def __init__(self, folder):
        self.path = folder / 'admin.sqlite'
        self.warning = ''

    def _open(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        db = sqlite3.connect(self.path, timeout=0.1)
        try:
            db.execute('CREATE TABLE IF NOT EXISTS changes (id INTEGER PRIMARY KEY, stamp INTEGER, '
                       'actor TEXT, operation TEXT, subject TEXT, outcome TEXT)')
        except BaseException:
            db.close()
            raise
        return db

    def record(self, actor, operation, subject='', outcome='completed'):
        try:
            with closing(self._open()) as db, db:
                db.execute('INSERT INTO changes(stamp,actor,operation,subject,outcome) VALUES(?,?,?,?,?)',
                           (int(time.time()),actor,operation,subject,outcome))
                db.execute('DELETE FROM changes WHERE id <= (SELECT MAX(id)-500 FROM changes)')
        except (sqlite3.Error, OSError):
            self.warning = 'Change history incomplete. Check storage and permissions.'
            print(self.warning,flush=True)

    def read(self):
        try:
            with closing(self._open()) as db:
                db.row_factory = sqlite3.Row
                events = db.execute('SELECT stamp,actor,operation,subject,outcome FROM changes ORDER BY id DESC LIMIT 500')
                return dict(changes=[dict(row) for row in events], warning=self.warning)
        except (sqlite3.Error, OSError):
            return dict(changes=[],warning='Change history unavailable. Check local storage.')
