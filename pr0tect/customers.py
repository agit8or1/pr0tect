"""Managed gateway authorization and tenant policies. No user-controlled scope in platform APIs."""
import asyncio
import ipaddress
import json
import os
import sqlite3
import time
from contextlib import closing
from . import operators
from .admin_security import networks
from .profile import Invalid, identifier, _shape
from .transport import Refused

ROLES=('platform','customer','security','operator','auditor')
BASE=dict(rate=5000,connections=64,deny='',countries='',max_body=1048576,maintenance=False)
DEFAULT=dict(name='',contact='',description='',enabled=True,services=32,connections=512,
             retain_hours=24,alert_blocks=20,window='00-24',policy=BASE)


def require(test,reason='Invalid customer settings.'):
    if not test:
        raise Invalid(reason)


def policy(data):
    _shape(data,set(BASE))
    require(all(type(data[k]) is type(v) for k,v in BASE.items()))
    require(1<=data['rate']<=5000 and 1<=data['connections']<=4096 and 1<=data['max_body']<=1048576)
    networks(data['deny'])
    require(all(c.isascii() and len(c)==2 and c.isalpha() and c.isupper() for c in data['countries'].split()),
            'Use uppercase country codes separated by spaces.')


class Customers:
    def __init__(self,app,folder):
        self.app=app
        self.path=folder/'customers.sqlite'
        self.auth=app.authorization
        self.file=self.auth.db if self.auth else folder/'local-operators.sqlite'
        if self.auth and (folder/'rbac-v1').exists():
            require(self.file.is_file() and self.path.is_file(),'Restore customer and operator databases before startup.')
        with closing(operators.connect(self.file)) as accounts, accounts:
            if not accounts.execute("SELECT 1 FROM sqlite_master WHERE name='gateway_roles'").fetchone():
                require(not (folder/'rbac-v1').exists(),'Missing role assignments. Restore the operator database.')
                backup=folder/'accounts-before-rbac.sqlite'
                if not backup.exists() and self.auth:
                    with closing(sqlite3.connect(backup)) as dest:
                        os.chmod(backup,0o600)
                        accounts.backup(dest)
                accounts.execute('BEGIN IMMEDIATE')
                accounts.execute('CREATE TABLE gateway_roles(name TEXT PRIMARY KEY,role TEXT,customers TEXT)')
                accounts.execute("INSERT INTO gateway_roles SELECT name,'platform','[]' FROM operators WHERE tenant=? AND role='admin'",(operators.TENANT,))
        with closing(sqlite3.connect(self.path)) as db,db:
            os.chmod(self.path,0o600)
            require(db.execute('PRAGMA user_version').fetchone()[0] in (0,1),'Unsupported customer database.')
            db.execute('CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY,kind TEXT,owner TEXT,subject TEXT,actor TEXT,at INTEGER,data TEXT)')
            db.execute('PRAGMA user_version=1')
            self.data={}
            for k,t,n,v in db.execute('SELECT kind,owner,subject,data FROM versions ORDER BY id'):
                self.data[k,t,n]=json.loads(v)
        for tenant in {'default',*(x['tenant'] for x in app.listeners.fabric.contexts.values())}:
            self.ensure(tenant)
        if self.auth:
            (folder/'rbac-v1').touch(mode=0o600,exist_ok=True)
            self.auth.customers=self
            self.auth.team.customers=self
        app.listeners.customers=self
        app.listeners.service_limit=self.data.get(('listeners','',''),32)

    def ensure(self,t):
        identifier(t)
        if ('customer',t,'') not in self.data:
            self.set('customer',t,'',dict(DEFAULT,name=t),'migration')

    def set(self,k,t,n,value,actor):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('INSERT INTO versions VALUES(NULL,?,?,?,?,?,?)',(k,t,n,actor,int(time.time()),json.dumps(value)))
        self.data[k,t,n]=value

    def account(self,name):
        if not self.auth:
            return 'platform',[]
        with closing(operators.connect(self.file)) as db:
            row=db.execute("SELECT g.role,g.customers FROM gateway_roles g JOIN operators o USING(name) WHERE g.name=? AND o.enabled=1 AND o.tenant=? AND o.role='admin'",(name,operators.TENANT)).fetchone()
        if not row or row[0] not in ROLES:
            raise Refused(403)
        return row[0],json.loads(row[1])

    def assign(self,name,role,ids,actor,invite=False):
        require(role in ROLES and type(ids) is list and name!=actor)
        require(all(('customer',identifier(t),'') in self.data for t in ids))
        require(bool(ids)==(role!='platform'),'Select customers for delegated roles only.')
        with closing(operators.connect(self.file)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            exists=db.execute('SELECT 1 FROM operators WHERE name=? AND tenant=?',(identifier(name),operators.TENANT)).fetchone()
            require(bool(exists)!=invite,'Check account name.')
            db.execute('INSERT OR REPLACE INTO gateway_roles VALUES(?,?,?)',(name,role,json.dumps(ids)))
        if self.auth:
            self.auth.sessions={k:v for k,v in self.auth.sessions.items() if v[0]!=name}
            self.auth.team.pending={k:v for k,v in self.auth.team.pending.items() if v['creator']!=name}

    def customer(self,t):
        return self.data.get(('customer',t,''),DEFAULT)

    def layers(self,item):
        t=item.context['tenant']
        return dict(platform=self.data.get(('global','',''),BASE),
                    customer=self.customer(t)['policy'],
                    service=self.data.get(('service',t,item.c['name']),BASE))

    def limit(self,item,key):
        return min(layer[key] for layer in self.layers(item).values())

    def paused(self,item):
        return (not self.customer(item.context['tenant'])['enabled'] or
                any(layer['maintenance'] for layer in self.layers(item).values()))

    def deny(self,item,ip):
        c=self.customer(item.context['tenant'])
        if not c['enabled']:
            return 'Customer disabled'
        for origin,layer in self.layers(item).items():
            if layer['maintenance']:
                return origin+' maintenance'
            if any(ip in n for n in networks(layer['deny'])):
                return origin+' network restriction'
            if layer['countries']:
                country=self.auth.security.policy.country(ip) if self.auth else None
                if not country or country in layer['countries'].split():
                    return origin+' country restriction'
        return ''

    def capacity(self,item):
        t=item.context['tenant']
        def count(s):
            return len(s.tasks)+(len(s.companion.paths) if s.companion else 0)
        services=list(self.app.listeners.items.values())
        return (count(item)>=self.limit(item,'connections') or
                sum(count(s) for s in services if s.context['tenant']==t)>=self.customer(t)['connections'] or
                sum(map(count,services))>=self.data.get(('capacity','',''),2048))

    def quota(self,item):
        t=item.context['tenant']
        require(self.customer(t)['enabled'],'Customer disabled.')
        require(sum(s.context['tenant']==t and s.c['name']!=item.c['name']
                    for s in self.app.listeners.items.values())<self.customer(t)['services'],'Customer quota reached.')


    def view(self,actor):
        role,ids=self.account(actor)
        platform=role=='platform'
        tenants={t:v for (k,t,n),v in self.data.items() if k=='customer' and (platform or t in ids)}
        routes=self.app.listeners
        services=[]
        cutoff={}
        for s in routes.items.values():
            t=s.context['tenant']
            if t not in tenants:
                continue
            row=s.status()
            row['layers']=self.layers(s)
            if s.c['kind']=='https':
                rules=self.app.firewall
                row['inspection']=dict(ready=bool(rules.pools) and rules.available,
                    policy=rules.state['current']['policies'].get(s.c['name'],{}),
                    custom=[r['id'] for r in self.app.settings.config['rules'] if r['service']==s.c['name']],
                    patches=[dict(template=r['rule']['name'],state=r['state']) for r in
                        self.app.intelligence.view()['rules'] if r['attached'] and r['service']==s.c['name']])
            row['effective']={key:self.limit(s,key) for key in ('connections','max_body','rate')}
            row['effective']['rate']=min(s.c['rate'],row['effective']['rate'])
            row['alerts']=[]
            if s.error or any(n['healthy'] is False for n in s.pool.nodes):
                row['alerts'].append('Check backend connectivity and health.')
            if s.counts['blocked']>=tenants[t]['alert_blocks']:
                row['alerts'].append('Review blocked connections since startup.')
            services.append(row)
            cutoff[s.instance]=time.time()-3600*tenants[t]['retain_hours']
        events=[x for x in routes.activity.events if x['instance'] in cutoff and x['time']>=cutoff[x['instance']]][:200]
        users=[]
        if platform:
            with closing(operators.connect(self.file)) as db:
                users=[dict(name=n,role=r,customers=json.loads(ts)) for n,r,ts in db.execute(
                    'SELECT name,role,customers FROM gateway_roles ORDER BY name')]
        versions=[]
        with closing(sqlite3.connect(self.path)) as db:
            for v,k,t,n,at in db.execute('SELECT id,kind,owner,subject,at FROM versions ORDER BY id DESC'):
                if k!='draft' and (platform or t in tenants):
                    versions.append(dict(id=v,kind=k,owner=t,subject=n,at=at))
                    if len(versions)>=100:
                        break
        return dict(role=role,actor=actor,customers=tenants,services=services,users=users,versions=versions,
                    networks={n:c for n,c in routes.fabric.contexts.items() if c['tenant'] in tenants},
                    events=events,defaults=DEFAULT,listeners=routes.service_limit,capacity=self.data.get(('capacity','',''),2048),
                    global_policy=self.data.get(('global','',''),BASE))

    async def request(self,actor,action,d):
        role,ids=self.account(actor)
        platform=role=='platform'
        if action=='draft':
            if not platform:
                raise Refused(403)
            key=identifier(d['name'])
            if 'fields' not in d:
                return dict(fields=self.data.get(('draft',actor,key),{}))
            fields=d['fields']
            allowed={'kind','upstream','methods','rate','algorithm','weight','recovery','interval','sticky',
                     'network','name','host','port','address','path','identity','public','dispatch','prefix','exact',
                     'allow','deny','servers'}
            require(type(fields) is dict and set(fields)<=allowed and
                    all(type(v) is str and len(v)<=4096 for v in fields.values()))
            self.set('draft',actor,key,fields,actor)
            return dict(saved=True)
        if action=='read':
            return self.view(actor)
        if role=='auditor':
            raise Refused(403)
        routes=self.app.listeners
        async with routes.lock:
            if self.account(actor)!=(role,ids):
                raise Refused(403)
            if action in ('assign','invite'):
                if not platform or not self.auth or self.auth.lock.locked():
                    raise Refused(403)
                name=d['name']
                if action=='invite':
                    require(name not in self.auth.team.pending,'Invitation already pending.')
                    result=self.auth.team.manage(self.auth,actor,'invite',dict(name=name))
                    try:
                        self.assign(name,d['role'],d['customers'],actor,True)
                    except Exception:
                        self.auth.team.pending.pop(name,None)
                        raise
                    return dict(self.view(actor),link=result['link'])
                self.assign(name,d['role'],d['customers'],actor)
                return self.view(actor)
            k,t,n,value=action,d.get('tenant',''),d.get('service',''),d.get('value')
            if action=='rollback':
                with closing(sqlite3.connect(self.path)) as db:
                    row=db.execute('SELECT kind,owner,subject,data FROM versions WHERE id=?',(d['id'],)).fetchone()
                if not row:
                    raise Refused(403)
                k,t,n,raw=row
                value=json.loads(raw)
            if not platform and (t not in ids or k not in ('service','customer','operate')):
                raise Refused(403)
            if k in ('service','operate'):
                s=routes.items.get(n)
                if not s or s.context['tenant']!=t:
                    raise Refused(403)
                if k=='operate':
                    if role=='security' or value not in ('probe','stop','start'):
                        raise Refused(403)
                    await routes.change(value,dict(name=n))
                    return self.view(actor)
                if role=='operator':
                    raise Refused(403)
                policy(value)
            elif k=='customer':
                if role not in ('customer','platform') or n:
                    raise Refused(403)
                identifier(t)
                _shape(value,set(DEFAULT))
                require(all(type(value[key]) is type(v) for key,v in DEFAULT.items()))
                if not platform:
                    old=self.customer(t)
                    if any(value[key]!=old[key] for key in ('enabled','services','connections','name')):
                        raise Refused(403)
                require(value['name'].strip() and all(len(v)<=500 for v in value.values() if isinstance(v,str)))
                require(1<=value['services']<=256 and 1<=value['connections']<=8192 and
                        1<=value['retain_hours']<=720 and 1<=value['alert_blocks']<=1000000)
                policy(value['policy'])
            elif k=='listeners' and platform and not t and not n:
                require(type(value) is int and max(len(routes.items),1)<=value<=256)
            elif k in ('global','capacity') and platform and not t and not n:
                if k=='capacity':
                    require(type(value) is int and 1<=value<=16384)
                else:
                    policy(value)
            else:
                raise Refused(403)
            if k in ('customer','global','service'):
                layer=value['policy'] if k=='customer' else value
                if layer['countries']:
                    require(self.auth and self.auth.security and self.auth.security.policy.entries,
                            'Load local country mappings before restricting countries.')
            self.set(k,t,n,value,actor)
            if k=="listeners":
                routes.service_limit=value
            for s in routes.items.values():
                if (not t or t==s.context['tenant']) and (not n or n==s.c['name']):
                    if not self.customer(s.context['tenant'])['enabled'] or any(p['maintenance'] for p in self.layers(s).values()):
                        for task in list(s.tasks):
                            task.cancel()
                        if s.companion:
                            for peer in list(s.companion.paths):
                                s.companion.drop(peer)
            return self.view(actor)
