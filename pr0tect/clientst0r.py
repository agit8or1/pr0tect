"""Private incident plans for signed events. No external ticket writes."""
from . import connect
from .coverage import fingerprint
from .profile import Invalid,identifier


def setup(inv):
    inv._db.execute('''CREATE TABLE IF NOT EXISTS customer_routes(
        tenant TEXT, connection TEXT, service TEXT, organization INTEGER,
        PRIMARY KEY(tenant,connection))''')
    inv._db.execute('''CREATE TABLE IF NOT EXISTS customer_steps(
        seq INTEGER PRIMARY KEY, tenant TEXT, connection TEXT, incident TEXT,
        event TEXT, kind TEXT, severity TEXT, occurred INTEGER,
        UNIQUE(tenant,connection,event))''')
    inv._db.execute('''CREATE INDEX IF NOT EXISTS customer_history
        ON customer_steps(tenant,connection,incident,seq)''')


def route(inv,service,connection,organization,approval=None):
    """Freeze the reviewed Customer 360 organization before the first incident."""
    if type(organization) is not int or not 0<organization<2**63:
        raise Invalid('Expected a positive Customer 360 organization ID.')
    with inv._write():
        row = connect._grant(inv,connection)
        setup(inv)
        if row['service']!=identifier(service):
            raise Invalid('Unexpected service mapping.')
        data = dict(tenant=inv.tenant,service=service,connection=connection,
                    grant=row['grant_id'],organization=organization,mode='preview-only')
        expected = fingerprint([inv.user,data])
        if approval is None:
            return dict(data,approval=expected)
        if approval!=expected or inv._db.execute(
                'SELECT 1 FROM connect_alerts WHERE connection=?',(connection,)).fetchone():
            raise Invalid('Review a new, unused connection before mapping.')
        result = inv._db.execute('INSERT OR IGNORE INTO customer_routes VALUES(?,?,?,?)',
                                 (inv.tenant,connection,service,organization))
        if not result.rowcount:
            raise Invalid('Customer mapping already set.')
        inv._event(service,'customer_route',dict(data,actor=inv.user))
        return data


def record(inv,row,event):
    """Called inside the verified alert transaction after order and replay checks."""
    db = inv._db
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='customer_routes'").fetchone():
        return
    scope = inv.tenant,row['connection']
    route = db.execute('SELECT organization FROM customer_routes WHERE tenant=? AND connection=? AND service=?',
                       (*scope,row['service'])).fetchone()
    if not route:
        return
    incident = fingerprint([*scope,row['service'],route[0],event['data']['alert_id']])
    last = db.execute('''SELECT kind FROM customer_steps WHERE tenant=? AND connection=?
        AND incident=? ORDER BY seq DESC LIMIT 1''',(*scope,incident)).fetchone()
    if event['type']=='alert.resolved':
        kind = 'recovery_note'
    elif not last:
        kind = 'open'
    elif last[0]=='recovery_note':
        kind = 'reopen'
    else:
        kind = 'update'
    db.execute('''INSERT INTO customer_steps(tenant,connection,incident,event,kind,severity,occurred)
                  VALUES(?,?,?,?,?,?,?)''',(*scope,incident,event['id'],kind,event['data']['severity'],
                                            event['occurred_at']))


def plan(inv,connection,after=0):
    if type(after) is not int or not 0<=after<2**63:
        raise Invalid('Invalid incident cursor.')
    with inv._write():
        row = connect._grant(inv,connection)
        setup(inv)
        scope = inv.tenant,connection
        route = inv._db.execute('''SELECT organization FROM customer_routes
            WHERE tenant=? AND connection=? AND service=?''',(*scope,row['service'])).fetchone()
        if not route:
            raise Invalid('No approved customer mapping.')
        steps = inv._db.execute('''SELECT seq,incident,event,kind,severity,occurred FROM customer_steps
            WHERE tenant=? AND connection=? AND seq>? ORDER BY seq LIMIT 101''',(*scope,after)).fetchall()
        return dict(organization=route[0],service=row['service'],mode='preview-only',
                    steps=[dict(step) for step in steps[:100]],more=len(steps)>100)
