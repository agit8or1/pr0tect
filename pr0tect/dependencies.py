"""Administrator-declared service relationships. Never initiate network requests."""
from collections import defaultdict
import hmac
import json

from .profile import Invalid, identifier

TABLE = """CREATE TABLE IF NOT EXISTS service_dependencies (
    tenant TEXT, service TEXT, body TEXT NOT NULL, mac TEXT NOT NULL,
    PRIMARY KEY(tenant,service))"""
LIMIT = 8


def read(inv):
    inv.require(admin=True)
    db = inv._db
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_dependencies'").fetchone():
        return {}
    links = {}
    for key,body,mac in db.execute('SELECT service,body,mac FROM service_dependencies WHERE tenant=?',
                                   (inv.tenant,)):
        if (not isinstance(body,str) or not isinstance(mac,str) or not mac.isascii()
                or not hmac.compare_digest(mac,inv._mac(key,'dependencies-v1',body))):
            raise Invalid('Service dependencies could not be verified.')
        links[key] = json.loads(body)
    return links


def reachable(links, service):
    pending = list(links.get(service,()))
    seen = set()
    while pending:
        key = pending.pop()
        if key not in seen:
            seen.add(key)
            pending.extend(links.get(key,()))
    return seen


def update(inv, service, requires):
    inv.require(admin=True)
    identifier(service)
    if not isinstance(requires,list) or len(requires)>LIMIT:
        raise Invalid('Select up to eight dependencies.')
    targets = sorted(identifier(key) for key in requires)
    if len(set(targets)) != len(targets):
        raise Invalid('Select each dependency only once.')
    with inv._write():
        for key in [service,*targets]:
            inv.show(key)
        links = read(inv)
        before = links.get(service,[])
        links[service] = targets
        if service in reachable(links,service):
            raise Invalid('A service cannot depend on itself, even through another service.')
        if before != targets:
            db = inv._db
            db.execute(TABLE)
            body = json.dumps(targets)
            db.execute('INSERT OR REPLACE INTO service_dependencies VALUES(?,?,?,?)',
                       (inv.tenant,service,body,inv._mac(service,'dependencies-v1',body)))
            inv._event(service,'dependency_change',dict(operator=inv.user,before=before,after=targets))
            scope = inv.tenant,service
            db.execute("""DELETE FROM events WHERE tenant=? AND service=? AND kind='dependency_change'
                AND id <= (SELECT id FROM events WHERE tenant=? AND service=? AND kind='dependency_change'
                ORDER BY id DESC LIMIT 1 OFFSET 100)""",(*scope,*scope))
    return dict(service=service,requires=targets)


def annotate(inv, rows):
    """Attach upstream observations without replacing any service's own test result."""
    links = read(inv)
    states = {}
    reverse = defaultdict(list)
    for row in rows:
        key = row['service']
        state = row.get('state') or (row.get('health') or {}).get('state','unchecked')
        if row.get('error') or row.get('schedule_error'):
            state = 'unknown'
        states[key] = state
        for target in links.get(key,[]):
            reverse[target].append(key)
    for row in rows:
        key = row['service']
        row['requires'] = links.get(key,[])
        row['required_by'] = sorted(reverse[key])
        issues = []
        for target in sorted(reachable(links,key)):
            state = states.get(target,'unknown')
            if state != 'healthy':
                issues.append(dict(service=target,state=state,direct=target in row['requires']))
        row['upstream_issues'] = issues
        if 'attention' in row and any(i['state']!='maintenance' for i in issues):
            row['attention'] = True
    return rows
