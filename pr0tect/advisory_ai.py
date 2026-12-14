"""Opt-in, fixed-price HTTPS second opinions. No control over approval or publication."""
import http.client
from http.client import HTTPSConnection
import json
import re
import ssl
from urllib.parse import urlsplit

from .coverage import fingerprint
from .profile import Invalid, identifier
from .store import utcnow
from .validation import assessment

POLICY = '''CREATE TABLE IF NOT EXISTS ai_policy(
    tenant TEXT PRIMARY KEY, provider TEXT, host TEXT, price INTEGER,
    cents INTEGER, max_bytes INTEGER, version INTEGER)'''
USAGE = '''CREATE TABLE IF NOT EXISTS ai_usage(
    tenant TEXT, month TEXT, spent INTEGER, sent INTEGER, PRIMARY KEY(tenant,month))'''
RECEIPTS = '''CREATE TABLE IF NOT EXISTS ai_receipts(
    tenant TEXT, approval TEXT, PRIMARY KEY(tenant,approval))'''


def require(ok):
    if not ok:
        raise Invalid('Invalid or outdated provider approval.')


def configure(inv,service,provider,origin='',price=0,cents=0,max_bytes=0):
    """One monthly budget across every service and provider in this tenant."""
    inv.require(admin=True)
    identifier(provider)
    require(all(type(n) is int and 0<=n<=10**7 for n in (price,cents,max_bytes)))
    host = ''
    if provider=='local':
        require(not origin and not (price or cents or max_bytes))
    else:
        require(isinstance(origin,str) and re.fullmatch(r'https://[a-z0-9.-]{3,253}',origin))
        host = urlsplit(origin).hostname
        require('.' in host and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x)
                                    for x in host.split('.')))
        require(0<price<=cents and max_bytes>0)
    with inv._write():
        inv.show(service)
        db = inv._db
        for sql in (POLICY,USAGE,RECEIPTS):
            db.execute(sql)
        db.execute('''INSERT INTO ai_policy VALUES(?,?,?,?,?,?,1)
            ON CONFLICT(tenant) DO UPDATE SET provider=excluded.provider,host=excluded.host,
            price=excluded.price,cents=excluded.cents,max_bytes=excluded.max_bytes,version=version+1''',
            (inv.tenant,provider,host,price,cents,max_bytes))
        inv._event(service,'ai_policy',dict(actor=inv.user,provider=provider,host=host,
                                           price=price,cents=cents,max_bytes=max_bytes))
    return dict(provider=provider,scope='workspace',enabled=provider!='local')


def _plan(inv,service,key):
    report = assessment(inv,service,key)
    # Only boolean indicators cross the boundary. No strings from the evidence.
    checks = report['results']
    features = dict(quarantined=report['status']=='quarantined',objections=bool(report['objections']),
                    missed=bool(checks['missed']),untested=bool(checks['untested']),
                    false_positives=bool(checks['false_positives']))
    payload = json.dumps(features,sort_keys=True,separators=(',',':')).encode()
    local = 'hold' if any(features.values()) else 'review'
    db = inv._db
    month = utcnow().strftime('%Y-%m')
    plan = dict(provider='local',local=local,reason='disabled')
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_policy'").fetchone():
        return plan,payload
    policy = db.execute('SELECT * FROM ai_policy WHERE tenant=?',(inv.tenant,)).fetchone()
    if not policy or policy['provider']=='local':
        return plan,payload
    used = db.execute('SELECT spent,sent FROM ai_usage WHERE tenant=? AND month=?',
                      (inv.tenant,month)).fetchone() or (0,0)
    plan.update(provider=policy['provider'],destination='https://'+policy['host']+'/v1/review',
                month=month,price_cents=policy['price'],bytes=len(payload),payload=features,
                remaining_cents=policy['cents']-used[0],remaining_bytes=policy['max_bytes']-used[1])
    if plan['remaining_cents']<policy['price'] or plan['remaining_bytes']<len(payload):
        plan['reason'] = 'limit'
    else:
        plan['reason'] = 'approval-required'
        plan['approval'] = fingerprint([inv.tenant,inv.user,service,key,policy['version'],plan])
    return plan,payload


def preview(inv,service,key):
    return _plan(inv,service,key)[0]


def _post(host,payload):
    client = HTTPSConnection(host,timeout=4,context=ssl.create_default_context())
    try:
        client.request('POST','/v1/review',body=payload,headers={'Content-Type':'application/json'})
        with client.getresponse() as response:
            if response.status==200 and response.getheader('Content-Type')=='application/json':
                return response.read(129)
    finally:
        client.close()


def consult(inv,service,key,approved):
    with inv._write():
        plan,payload = _plan(inv,service,key)
        fallback = dict(source='local',advice=plan['local'],reason=plan['reason'])
        if 'approval' not in plan:
            return fallback
        require(approved==plan['approval'])
        db = inv._db
        receipt = db.execute('INSERT OR IGNORE INTO ai_receipts VALUES(?,?)',(inv.tenant,approved))
        require(receipt.rowcount==1)
        db.execute('''INSERT INTO ai_usage VALUES(?,?,?,?) ON CONFLICT(tenant,month)
            DO UPDATE SET spent=spent+excluded.spent,sent=sent+excluded.sent''',
            (inv.tenant,plan['month'],plan['price_cents'],len(payload)))
        inv._event(service,'ai_reserved',dict(provider=plan['provider'],actor=inv.user,
                   assessment=key,month=plan['month'],bytes=len(payload),cents=plan['price_cents']))
    # Never refund ambiguous attempts or follow redirects. Provider output is an enum only.
    try:
        raw = _post(urlsplit(plan['destination']).hostname,payload)
        if raw in (b'{"advice":"review"}',b'{"advice":"hold"}'):
            suggestion = json.loads(raw)['advice']
            return dict(source=plan['provider'],local=plan['local'],
                        advice='hold' if 'hold' in (suggestion,plan['local']) else 'review')
    except (OSError,http.client.HTTPException):
        pass
    return dict(fallback,reason='provider-unavailable')
