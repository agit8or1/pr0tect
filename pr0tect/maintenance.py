"""One bounded maintenance window per wizard service, scoped to the workspace."""
from datetime import timedelta
import hmac
import json

from .profile import Invalid, _utc
from .store import stamp, utcnow

TABLE = """CREATE TABLE IF NOT EXISTS health_windows (
    tenant TEXT, service TEXT, body TEXT NOT NULL, mac TEXT NOT NULL,
    PRIMARY KEY(tenant,service))"""


def current(inv, service):
    inv.require(admin=True)
    db = inv._db
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='health_windows'").fetchone():
        return None
    row = db.execute('SELECT body,mac FROM health_windows WHERE tenant=? AND service=?',
                     (inv.tenant,service)).fetchone()
    if not row:
        return None
    if (not isinstance(row[0],str) or not isinstance(row[1],str) or not row[1].isascii()
            or not hmac.compare_digest(inv._mac(service,'window-v1',row[0]),row[1])):
        # A damaged schedule must never suppress an availability check.
        return dict(active=False,invalid=True)
    window = json.loads(row[0])
    now = utcnow()
    if now >= _utc(window['end']):
        return None
    return dict(window,active=now >= _utc(window['start']))


def change(inv, service, minutes, start=None):
    from .health_watch import approved

    inv.require(admin=True)
    inv.show(service)
    if type(minutes) is not int or not 0 <= minutes <= 1440:
        raise Invalid('Choose a duration of 1 to 1440 minutes or cancel the window.')
    with inv._write():
        db = inv._db
        db.execute(TABLE)
        existing = current(inv,service)
        if minutes:
            approved(inv,service)
            if existing:
                raise Invalid('Cancel the existing window before scheduling another.')
            now = utcnow()
            if start is not None and not isinstance(start,str):
                raise Invalid('Use a UTC start time.')
            when = _utc(start) if start is not None else now
            if not now <= when <= now+timedelta(days=30):
                raise Invalid('Choose a future start within 30 days or leave it blank to start now.')
            window = dict(start=stamp(when),end=stamp(when+timedelta(minutes=minutes)))
            body = json.dumps(window,sort_keys=True)
            db.execute('INSERT OR REPLACE INTO health_windows VALUES(?,?,?,?)',
                       (inv.tenant,service,body,inv._mac(service,'window-v1',body)))
            action = 'scheduled'
        else:
            if not existing or start is not None:
                raise Invalid('No matching maintenance window to cancel.')
            window = existing
            db.execute('DELETE FROM health_windows WHERE tenant=? AND service=?',(inv.tenant,service))
            action = 'cancelled'
        inv._event(service,'health_window',dict(window,action=action,operator=inv.user))
        scope = inv.tenant,service
        db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='health_window'
            AND id <= (SELECT id FROM events WHERE tenant=? AND service=? AND kind='health_window'
            ORDER BY id DESC LIMIT 1 OFFSET 100)""",(*scope,*scope))
    return dict(service=service,action=action,window=current(inv,service))
