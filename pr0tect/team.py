"""Single-use administrator invitations and session revocation."""
from contextlib import closing
import hashlib
import hmac
import secrets
import time
from urllib.parse import parse_qs

from . import access, enrollment, operators
from .profile import Invalid, _shape, identifier
from .transport import Refused


def form(error='', invite=None):
    kind, html = enrollment.page(error, invite['ticket'] if invite else '', invite['seed'] if invite else None,
                                 invite['name'] if invite else '')
    html = html.replace(b'/setup', b'/invite').replace(b'Set up pr0tect', b'Join pr0tect')
    html = html.replace(b'printed by the installer on your VM', b'from your administrator')
    if invite:
        html = html.replace(b'name="name"', b'name="name" readonly')
    return kind, html


class Team:
    def __init__(self):
        self.pending = {}

    def prune(self):
        now = time.monotonic()
        self.pending = {k:v for k,v in self.pending.items() if v['end'] > now}

    def manage(self, sessions, actor, action, data):
        if sessions.lock.locked():
            raise Invalid('Sign-in in progress. Try again.')
        self.prune()
        _shape(data, set() if action == 'users' else {'name'})
        link = None
        with closing(operators.connect(sessions.db)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            accounts = {r['name']:bool(r['enabled']) for r in db.execute(
                "SELECT name,enabled FROM operators WHERE tenant=? AND role='admin' ORDER BY name", (operators.TENANT,))}
            if not accounts.get(actor):
                raise Invalid('Sign in again.')
            if action != 'users':
                name = identifier(data['name'])
                if name == actor:
                    raise Invalid('Use another active administrator to manage this account.')
                if action == 'invite':
                    if name in accounts or name in self.pending or len(self.pending) >= 16:
                        raise Invalid('Choose an unused name or cancel a pending invitation.')
                    token = secrets.token_urlsafe(32)
                    digest = hashlib.sha256(token.encode()).digest()
                    self.pending[name] = dict(name=name, creator=actor, digest=digest,
                                              end=time.monotonic()+900, expires=int(time.time())+900)
                    if hasattr(self,'customers'):
                        db.execute("INSERT OR REPLACE INTO gateway_roles VALUES(?,'platform','[]')",(name,))
                    link = '/invite#setup='+token
                elif action == 'cancel' and name in self.pending:
                    del self.pending[name]
                elif action in ('enable','disable','revoke') and name in accounts:
                    if action != 'revoke':
                        accounts[name] = action == 'enable'
                        db.execute("UPDATE operators SET enabled=? WHERE tenant=? AND name=? AND role='admin'",
                                   (accounts[name],operators.TENANT,name))
                    sessions.sessions = {k:v for k,v in sessions.sessions.items() if v[0] != name}
                    self.pending = {k:v for k,v in self.pending.items() if v['creator'] != name}
                else:
                    raise Invalid('Unknown account or operation. Reload the list.')
        if action != 'users' and sessions.history:
            sessions.history.record(actor,'Account '+action,name)
        return dict(operator=actor,link=link,
                    users=[dict(name=n,enabled=e,sessions=sum(s[0]==n for s in sessions.sessions.values()))
                           for n,e in accounts.items()],
                    invites=[dict(name=n,expires=i['expires']) for n,i in self.pending.items()])

    def submit(self, path, target, body, peer):
        self.prune()
        try:
            fields = parse_qs(body.decode(),strict_parsing=True,max_num_fields=5,keep_blank_values=True)
            start = target == b'/invite/start'
            _shape(fields, {'claim'} if start else {'ticket','name','password','confirm','code'})
            if any(len(v)!=1 for v in fields.values()):
                raise ValueError
        except ValueError:
            raise Refused(400) from None
        d = {k:v[0] for k,v in fields.items()}
        if start:
            digest = hashlib.sha256(d['claim'].strip().encode()).digest()
            for item in self.pending.values():
                if hmac.compare_digest(item['digest'],digest) and 'peer' not in item:
                    item.update(peer=peer,ticket=secrets.token_urlsafe(32),seed=secrets.token_bytes(20))
                    return form('',item)
        else:
            item = self.pending.get(d['name'])
            if item and item.get('peer') == peer and hmac.compare_digest(item['ticket'].encode(),d['ticket'].encode()):
                with closing(operators.connect(path)) as db, db:
                    db.execute('BEGIN IMMEDIATE')
                    if not db.execute("SELECT 1 FROM operators WHERE tenant=? AND name=? AND enabled=1 AND role='admin'",
                                      (operators.TENANT,item['creator'])).fetchone() or db.execute(
                            'SELECT 1 FROM operators WHERE tenant=? AND name=?',(operators.TENANT,item['name'])).fetchone():
                        raise Refused(403)
                    if d['password'] != d['confirm']:
                        return form('Passwords do not match.',item)
                    try:
                        access.register(db,access.Login(operators.TENANT,item['name'],d['password'],d['code']),item['seed'])
                    except Invalid as exc:
                        return form(str(exc),item)
                del self.pending[item['name']]
                return item['name']
        return form('Invitation expired or already opened. Request a new invitation.')
