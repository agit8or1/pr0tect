"""Offline receiver for the Agit8or Connect v1 webhook profile. No network or remote actions."""
import base64
import hashlib
import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .profile import Invalid, _shape, _unique, identifier
from .store import digest, utcnow

ALERTS = ('alert.raised', 'alert.updated', 'alert.resolved')
CONTROL = ('connect.test', 'connect.connection.revoked')
LIMIT = 50000
TABLES = (
    'CREATE TABLE IF NOT EXISTS connect_paired(connection TEXT PRIMARY KEY)',
    '''CREATE TABLE IF NOT EXISTS connect_grants(
       connection TEXT PRIMARY KEY, tenant TEXT, service TEXT, sender TEXT, receiver TEXT,
       grant_id TEXT, pub TEXT UNIQUE, allowed TEXT, active INTEGER)''',
    '''CREATE TABLE IF NOT EXISTS connect_receipts(
       connection TEXT, event TEXT, sha TEXT, PRIMARY KEY(connection,event))''',
    '''CREATE TABLE IF NOT EXISTS connect_alerts(
       connection TEXT, reference TEXT, severity TEXT, state TEXT, observed INTEGER, updates INTEGER,
       PRIMARY KEY(connection,reference))''',
)


def _uuid(value):
    if not isinstance(value, str) or len(value) != 36:
        raise Invalid('Expected a canonical UUID.')
    try:
        parsed = UUID(value)
    except ValueError:
        raise Invalid('Invalid UUID.') from None
    if str(parsed) != value or not parsed.int:
        raise Invalid('Expected a nonzero canonical UUID.')
    return value


def _canonical(data):
    # This profile accepts only fixed ASCII keys, ASCII identifiers and integers.
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def thumbprint(raw):
    jwk = dict(kty='OKP', crv='Ed25519', x=_b64(raw))
    return _b64(hashlib.sha256(_canonical(jwk)).digest())


def _setup(inv):
    for statement in TABLES:
        inv._db.execute(statement)


def bind(inv, service, config, *, paired=False):
    """Pin an independently approved, single-service connection. Revocation is terminal."""
    _shape(config, {'connection','sender','receiver','grant','public_key','events'})
    conn, sender, receiver = (_uuid(config[x]) for x in ('connection','sender','receiver'))
    key, events = config['public_key'], config['events']
    if (len({conn, sender, receiver}) != 3 or not isinstance(key, str)
            or not re.fullmatch('[0-9a-f]{64}', key) or key == '0'*64
            or not isinstance(events, list) or not 1 <= len(events) <= len(ALERTS)
            or any(e not in ALERTS for e in events) or len(set(events)) != len(events)):
        raise Invalid('Use distinct IDs, an Ed25519 public key and explicit alert permissions.')
    grant = identifier(config['grant'])
    kid = thumbprint(bytes.fromhex(key))
    with inv._write():
        inv.show(service)
        _setup(inv)
        if inv._db.execute('SELECT 1 FROM connect_grants WHERE connection=? OR pub=?',
                           (conn,key)).fetchone():
            raise Invalid('Use a new connection and a dedicated key.')
        inv._db.execute('INSERT INTO connect_grants VALUES(?,?,?,?,?,?,?,?,1)',
                        (conn,inv.tenant,service,sender,receiver,grant,key,json.dumps(events)))
        if paired:
            inv._db.execute('INSERT INTO connect_paired VALUES(?)',(conn,))
        inv._event(service,'connect_bind',dict(operator=inv.user,connection=conn,kid=kid,events=events))
    return dict(connection=conn, service=service, kid=kid, events=events)


def _grant(inv, conn):
    _setup(inv)
    row = inv._db.execute('SELECT * FROM connect_grants WHERE tenant=? AND connection=? AND active=1',
                          (inv.tenant,_uuid(conn))).fetchone()
    if not row:
        raise Invalid('Unknown or revoked connection.')
    return row


def _disable(inv, row, source):
    inv._db.execute('UPDATE connect_grants SET active=0 WHERE connection=? AND tenant=?',
                    (row['connection'],inv.tenant))
    inv._event(row['service'],'connect_revoke',
               dict(connection=row['connection'],operator=inv.user,source=source))
    return dict(status='revoked')


def revoke(inv, connection):
    with inv._write():
        return _disable(inv, _grant(inv, connection), 'local')


def _authenticate(row, headers, body, now):
    if not isinstance(headers, dict) or len(headers) > 6 or any(
            not isinstance(k,str) or not isinstance(v,str) or len(v)>128 for k,v in headers.items()):
        raise Invalid('Invalid headers.')
    h = _unique([(k.lower(),v) for k,v in headers.items()])
    _shape(h, {'agit8or-'+x for x in ('connection','event-id','timestamp','key-id','signature')},
           {'content-type'})
    event = _uuid(h['agit8or-event-id'])
    ts, signature = h['agit8or-timestamp'], h['agit8or-signature']
    key = bytes.fromhex(row['pub'])
    if (h['agit8or-connection'] != row['connection'] or h['agit8or-key-id'] != thumbprint(key)
            or h.get('content-type','application/json') != 'application/json'
            or not re.fullmatch('[1-9][0-9]{0,10}',ts) or abs(now-int(ts)) > 120
            or not re.fullmatch('[A-Za-z0-9_-]{86}',signature)):
        raise Invalid('Incorrect binding, timestamp or header format.')
    message = '\n'.join(('agit8or-connect-event-v1',row['connection'],event,ts,
                          row['sender'],row['receiver'],digest(body)))
    raw = base64.urlsafe_b64decode(signature+'==')
    if _b64(raw) != signature:
        raise Invalid('Noncanonical signature.')
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(raw,message.encode())
    except InvalidSignature:
        raise Invalid('Invalid event signature.') from None
    return event


def _transition(inv, row, env):
    kind, data = env['type'], env['data']
    _shape(data, {'alert_id','severity'})
    ref = identifier(data['alert_id'])
    severity = data['severity']
    if severity not in ('info','low','medium','high','critical'):
        raise Invalid('Invalid severity.')
    scope = row['connection'],ref
    prev = inv._db.execute('SELECT * FROM connect_alerts WHERE connection=? AND reference=?',
                           scope).fetchone()
    at = env['occurred_at']
    if prev and at <= prev['observed']:
        raise Invalid('Ambiguous or out-of-order condition change.')
    if kind != 'alert.raised' and (not prev or prev['state'] != 'open'):
        raise Invalid('No open condition for this change.')
    state = 'recovered' if kind == 'alert.resolved' else 'open'
    count = prev['updates']+1 if prev else 1
    inv._db.execute('INSERT OR REPLACE INTO connect_alerts VALUES(?,?,?,?,?,?)',
                    (*scope,severity,state,at,count))
    from .clientst0r import record
    record(inv,row,env)
    return dict(status='accepted',condition=ref,state=state,updates=count)


def receive(inv, connection, headers, body, *, bridge=None):
    if not isinstance(body,bytes) or not 0 < len(body) <= 8192:
        raise Invalid('Expected an event up to 8 KiB.')
    with inv._write():
        row = _grant(inv, connection)
        if inv._db.execute('SELECT 1 FROM connect_paired WHERE connection=?',(connection,)).fetchone():
            from .paired import EventBridge
            if type(bridge) is not EventBridge or bridge.inv is not inv:
                raise Invalid('This grant requires an active SDK pairing.')
            bridge.check(row)
        elif bridge is not None:
            raise Invalid('Expected a paired grant.')
        now = int(utcnow().timestamp())
        event = _authenticate(row, headers, body, now)
        try:
            env = json.loads(body.decode('ascii'),object_pairs_hook=_unique)
            _shape(env, {'id','type','sender','origin','tenant','version','correlation_id',
                         'causation_id','idempotency_key','hops','occurred_at','data'})
            if _canonical(env) != body:
                raise Invalid('Expected canonical bytes.')
        except (ValueError,RecursionError):
            raise Invalid('Malformed event.') from None
        kind = env['type']
        if (env['id'] != event or env['sender'] != row['sender']
                or type(env['version']) is not int or env['version'] != 1
                or type(env['hops']) is not int or env['hops'] < 0
                or type(env['occurred_at']) is not int or not 0 < env['occurred_at'] <= now+120
                or env['idempotency_key'] != event or env['causation_id'] != ''):
            raise Invalid('Unexpected event identity, time or version.')
        _uuid(env['correlation_id'])
        if kind in CONTROL:
            if env['tenant'] != '' or env['data'] != {}:
                raise Invalid('Expected an empty control event.')
        elif kind not in json.loads(row['allowed']) or env['tenant'] != row['grant_id']:
            raise Invalid('Event type or tenant not granted.')
        if env['origin'] == row['receiver'] or env['hops'] >= 4:
            return dict(status='ignored_loop')
        if env['origin'] != row['sender'] or env['hops']:
            raise Invalid('Forwarded events are unsupported.')
        db = inv._db
        prior = db.execute('SELECT sha FROM connect_receipts WHERE connection=? AND event=?',
                           (connection,event)).fetchone()
        if prior:
            if prior[0] != digest(body):
                raise Invalid('Event ID reused with different content.')
            return dict(status='duplicate')
        if kind == 'connect.connection.revoked':
            return _disable(inv,row,'peer')
        if db.execute('SELECT count(*) FROM connect_receipts WHERE connection=?',
                      (connection,)).fetchone()[0] >= LIMIT:
            raise Invalid('Receipt limit reached. Retire this connection.')
        result = dict(status='accepted') if kind in CONTROL else _transition(inv,row,env)
        db.execute('INSERT INTO connect_receipts VALUES(?,?,?)',(connection,event,digest(body)))
        inv._event(row['service'],'connect_event',dict(connection=connection,event=event,
                   operator=inv.user,kind=kind,sha256=digest(body)))
        return result


def status(inv, service):
    with inv._write():
        inv.show(service)
        _setup(inv)
        rows = inv._db.execute('''SELECT g.connection,g.active,g.grant_id,a.reference,a.severity,
            a.state,a.observed,a.updates FROM connect_grants g LEFT JOIN connect_alerts a
            ON g.connection=a.connection WHERE g.tenant=? AND g.service=?
            ORDER BY a.observed DESC,g.connection,a.reference LIMIT 101''',(inv.tenant,service)).fetchall()
        return dict(service=service,results=[dict(r) for r in rows[:100]],truncated=len(rows)>100)
