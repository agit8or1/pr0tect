"""Authenticated systemd control plane. No demo workspace, traffic or sample origins."""
import asyncio
import hmac
import json
from pathlib import Path
import secrets
import signal
import os


from .gateway_settings import Settings
from .profile import Invalid, _unique
from .live import Routes
from .customers import Customers
from .activity import AdminHistory
from .rulesets import Rulesets
# Older browser updaters import this public name to start both candidate workers.
from .waf import Firewall as Firewall
from .gateway_metrics import Operations
from .management import configure
from .response import LocalHTTP
from .software import accept_trial, installed
from . import __version__
from .intelligence import Intelligence
from .sizing import hardware
from .transport import Refused, values

ASSETS = Path(__file__).with_name('ui')
UPDATES = {b'/api/software/'+op for op in (b'check',b'previous',b'install',b'rollback')}


def bundle(names):
    return '\n'.join((ASSETS / name).read_text(encoding='utf-8') for name in names)


def document(state):
    nonce = secrets.token_hex(24)
    return (bundle(['managed.html']).replace('@@NONCE@@',nonce)
            .replace('@@CSS@@',bundle(['dashboard.css','views.css','sizing.css','managed.css','operations.css','customer_panel.css']))
            .replace('@@JS@@',bundle(['admin.js','listeners.js','sizing.js','activity.js','settings.js','operations.js','rulesets.js','uploads.js','intelligence.js','customer_panel.js','managed.js']))
            .replace('@@DATA@@',json.dumps(state).replace('<',r'\u003c')).encode())


class GatewayAdmin(LocalHTTP):
    def __init__(self, config, storage):
        super().__init__()
        self.machine = hardware()
        self.token = secrets.token_urlsafe(32)
        configure(self,config)
        self.firewall = Rulesets(storage)
        self.ops = Operations(self)
        self.ops.load(storage)
        self.listeners = Routes(self.address,storage,self.firewall)
        self.settings = Settings(storage)
        self.listeners.settings = self.settings
        self.intelligence = Intelligence(self,storage)
        self.settings.intelligence = self.intelligence
        self.history = AdminHistory(storage)
        self.listeners.history = self.history
        if self.authorization:
            self.authorization.history = self.history
            self.listeners.security = self.authorization.security
        self.customers=Customers(self,storage)
        self.software = installed()
        self.restart = None
        if self.software:
            self.software.browser = True
            self.software.trust_path = config / 'release-trust.json'
        self.gateway_revision = self.software.current['revision'] if self.software else 'source'

    def state(self):
        return dict(managed=True,intelligence=self.intelligence.summary(),ops=self.ops.snapshot(),version=__version__,signatures=self.settings.stats(),machine=self.machine,protection=self.listeners.snapshot(),
                    software=dict(self.software.status(), browser=True, automatic=bool(self.restart)) if self.software else None)

    async def route(self,message):
        head = message.head
        actor=getattr(message,'operator','')
        role,_=self.customers.account(actor)
        if head.method==b'GET' and not message.body and head.target in (b'/',b'/customers'):
            if role=='platform':
                return 'text/html; charset=utf-8',document(dict(self.state(),token=self.token))
            # The restricted portal must never serialize the platform state or admin bundle.
            html = (bundle(['customers.html']).replace('@@NONCE@@',secrets.token_hex(24))
                    .replace('@@CSS@@',bundle(['dashboard.css','managed.css','customer_panel.css']))
                    .replace('@@JS@@',bundle(['customer_panel.js'])).replace('@@TOKEN@@',self.token))
            return 'text/html; charset=utf-8',html.encode()
        if role!='platform' and not head.target.startswith(b'/api/customers/'):
            raise Refused(403)
        if head.method == b'GET' and not message.body:
            if head.target == b'/api/intelligence/uploads':
                return 'application/json',json.dumps(self.intelligence.uploads.status()).encode()
            if head.target == b'/api/intelligence/status':
                return 'application/json',json.dumps(self.intelligence.sync_status()).encode()
            if head.target == b'/api/software/progress' and self.software:
                step = self.software.progress if self.software.lock.locked() else None
                return 'application/json', json.dumps(dict(step=step)).encode()
            if head.target == b'/api/state':
                return 'application/json',json.dumps(self.state()).encode()
            raise Refused(404)
        auth = values(head.headers,b'x-pr0tect-session')
        if (head.method != b'POST' or values(head.headers,b'origin') != [self.url.encode()]
                or len(auth)!=1 or not hmac.compare_digest(auth[0],self.token.encode())):
            raise Refused(403)
        if head.target.startswith(b'/api/customers/'):
            if len(message.body)>65536 or values(head.headers,b'content-type')!=[b'application/json']:
                raise Refused(400)
            action=head.target[15:].decode('ascii','replace')
            try:
                payload=json.loads(message.body,object_pairs_hook=_unique)
                if not isinstance(payload,dict):
                    raise Refused(400)
                result=await self.customers.request(actor,action,payload)
                if action!='read':
                    self.history.record(actor,'Customer '+action,payload.get('tenant',''))
            except Invalid as exc:
                result=dict(error=str(exc))
            except (TypeError,KeyError,ValueError,OSError,RecursionError):
                result=dict(error='Check fields and authorized service health.')
        elif head.target.startswith(b'/api/intelligence/'):
            if len(message.body)>131072 or values(head.headers,b'content-type') != [b'application/json']:
                raise Refused(400)
            action=head.target.rsplit(b'/',1)[1].decode('ascii','replace')
            try:
                data=json.loads(message.body,object_pairs_hook=_unique)
                result=await self.intelligence.request(action,data,message.operator)
                if action not in ('read','search','detail','unmapped','products','assessment','research','categories','kev-changes','kev-traffic'):
                    self.history.record(message.operator,'Intelligence '+action)
            except Invalid as exc:
                result=dict(error=str(exc))
            except Exception:
                result=dict(error='Operation failed. Verify service, storage, provider and submitted fields.')
        elif head.target.startswith(b'/api/settings/'):
            if len(message.body)>8192 or values(head.headers,b'content-type') != [b'application/json']:
                raise Refused(400)
            action = head.target[14:].decode('ascii','replace')
            try:
                data = json.loads(message.body,object_pairs_hook=_unique)
                if action=='review':
                    result = self.ops.review(data,message.operator)
                    self.history.record(message.operator,'Finding '+result['decision'],result['event_id'])
                elif action.startswith('crs-'):
                    async with self.listeners.lock:
                        result = await self.firewall.request(action[4:],data,message.operator,self.listeners)
                    self.history.record(message.operator,action)
                elif action in ('users','invite','cancel','disable','enable','revoke'):
                    result = self.authorization.team.manage(self.authorization,message.operator,action,data)
                else:
                    result = await self.settings.change(action,data,self.listeners)
                    if action=='read':
                        result = self.ops.catalog(result)
                    else:
                        self.history.record(message.operator,'Settings '+action,
                                            data.get('id','') if action in ('toggle','delete') else '')
            except Invalid as exc:
                result = dict(error=str(exc))
            except (ValueError,TypeError,OSError,RecursionError):
                result = dict(error='Check the submitted fields and local storage.')
        elif head.target == b'/api/history' and message.body==b'{}':
            result = self.history.read()
        elif head.target.startswith(b'/api/live/'):
            if len(message.body)>131072 or values(head.headers,b'content-type') != [b'application/json']:
                raise Refused(400)
            action = head.target[10:].decode()
            result = await self.listeners.request(action,message.body,getattr(message,'session_key',None))
            if action == 'application-observe' and 'change' in result:
                self.history.record(message.operator,'observation-'+result.pop('change'),result['service'])
            if action in ('drain','network-add','network-remove','rd-enable','replace-certificate','start','enable','stop','remove','block','unblock','policy','reject-restriction','approve-restriction','rollback-restriction'):
                self.history.record(message.operator,action,result.pop('changed',''),
                                    'failed' if 'error' in result else 'completed')
                print('Service operation',action,'failed' if 'error' in result else 'completed',flush=True)
        elif self.software and head.target in UPDATES:
            action = head.target.split(b'/')[-1].decode()
            ticket = b''
            if action in ('install','rollback'):
                if len(message.body)>4096 or values(head.headers,b'content-type') != [b'application/json']:
                    raise Refused(400)
                try:
                    data = json.loads(message.body)
                    if (not isinstance(data,dict) or set(data) != {'ticket'}
                            or not all(isinstance(v,str) for v in data.values())):
                        raise ValueError
                    ticket = data['ticket'].encode('ascii')
                except ValueError:
                    raise Refused(400) from None
            elif message.body:
                raise Refused(400)

            # Sessions.guard already checked the operator, cookie, peer and security policy.
            async def verify():
                return message.session_key in self.authorization.sessions

            result = await self.software.request(action,ticket,session=message.session_key,verify=verify)
            if action in ('install','rollback'):
                self.history.record(message.operator, action, result.get('revision',''),
                                    'selected' if result.get('revision') else 'not selected')
            if (self.restart and action in ('install','rollback') and result.get('revision')
                    and result['state']=='restart'):
                result['automatic'] = True
                asyncio.get_running_loop().call_later(1,self.restart)
        else:
            raise Refused(404)
        return 'application/json',json.dumps(result).encode()


async def run(port):
    app = GatewayAdmin(Path('/etc/pr0tect'),Path.home()/'listeners')
    stop = asyncio.Event()
    if os.environ.get('PR0TECT_SYSTEMD') == '1' and os.environ.get('INVOCATION_ID'):
        app.restart = stop.set
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT,signal.SIGTERM):
        loop.add_signal_handler(sig,stop.set)
    try:
        await app.firewall.start()
        app.settings.load_catalog(manifest=app.firewall.manifest)
        await app.listeners.restore()
        url = await app.start(port)
        try:
            accept_trial(app.software,app.server,app.listeners)
            if app.software:
                app.software.record_start()
            app.history.record('system','Gateway started',app.gateway_revision)
            print(f'pr0tect service ready at {url}',flush=True)
            renew = asyncio.create_task(app.listeners.renew_loop())
            probes = asyncio.create_task(app.listeners.monitor_pools())
            uploads = asyncio.create_task(app.intelligence.uploads.loop())
            scheduler = asyncio.create_task(app.intelligence.loop())
            guard = asyncio.create_task(app.intelligence.guard())
            try:
                await stop.wait()
            finally:
                renew.cancel()
                probes.cancel()
                scheduler.cancel()
                guard.cancel()
                uploads.cancel()
                await asyncio.gather(renew,probes,scheduler,guard,uploads,return_exceptions=True)
        finally:
            await app.close()
    finally:
        await app.listeners.close()
        await app.firewall.close()
        for sig in (signal.SIGINT,signal.SIGTERM):
            loop.remove_signal_handler(sig)
    return {'gateway':'stopped'}


if __name__ == '__main__':
    asyncio.run(run(8787))
