"""Authenticated systemd control plane. No demo workspace, traffic or sample origins."""
import asyncio
import hmac
import json
from pathlib import Path
import secrets
import signal

from .live import Routes
from .waf import Firewall
from .management import configure
from .response import LocalHTTP
from .software import installed
from .transport import Refused, values

ASSETS = Path(__file__).with_name('ui')
UPDATES = {b'/api/software/'+op for op in (b'check',b'previous',b'install',b'rollback')}


def document(state):
    nonce = secrets.token_hex(24)
    def bundle(names):
        return '\n'.join((ASSETS / name).read_text(encoding='utf-8') for name in names)
    return (bundle(['managed.html']).replace('@@NONCE@@',nonce)
            .replace('@@CSS@@',bundle(['dashboard.css','views.css','managed.css']))
            .replace('@@JS@@',bundle(['admin.js','listeners.js','managed.js']))
            .replace('@@DATA@@',json.dumps(state).replace('<',r'\u003c')).encode())


class GatewayAdmin(LocalHTTP):
    def __init__(self, config, storage):
        super().__init__()
        self.token = secrets.token_urlsafe(32)
        configure(self,config)
        self.firewall = Firewall()
        self.listeners = Routes(self.address,storage,self.firewall)
        self.software = installed()
        self.gateway_revision = self.software.current['revision'] if self.software else 'source'

    def state(self):
        return dict(managed=True,protection=self.listeners.snapshot(),
                    software=self.software.status() if self.software else None)

    async def route(self,message):
        head = message.head
        if head.method == b'GET' and not message.body:
            if head.target == b'/':
                return 'text/html; charset=utf-8',document(dict(self.state(),token=self.token))
            if head.target == b'/api/state':
                return 'application/json',json.dumps(self.state()).encode()
            raise Refused(404)
        auth = values(head.headers,b'x-pr0tect-session')
        if (head.method != b'POST' or values(head.headers,b'origin') != [self.url.encode()]
                or len(auth)!=1 or not hmac.compare_digest(auth[0],self.token.encode())):
            raise Refused(403)
        if head.target.startswith(b'/api/live/'):
            if len(message.body)>131072 or values(head.headers,b'content-type') != [b'application/json']:
                raise Refused(400)
            action = head.target[10:].decode()
            result = await self.listeners.request(action,message.body)
            if action in ('start','enable','stop','remove'):
                print('Service operation',action,'failed' if 'error' in result else 'completed',flush=True)
        elif self.software and head.target in UPDATES and not message.body:
            code = values(head.headers,b'x-pr0tect-code')
            if len(code)>1:
                raise Refused(400)
            result = await self.software.request(head.target.split(b'/')[-1].decode(),code[0] if code else b'')
        else:
            raise Refused(404)
        return 'application/json',json.dumps(result).encode()


async def run(port):
    app = GatewayAdmin(Path('/etc/pr0tect'),Path.home()/'listeners')
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT,signal.SIGTERM):
        loop.add_signal_handler(sig,stop.set)
    try:
        await app.firewall.start()
        await app.listeners.restore()
        url = await app.start(port)
        try:
            print(f'pr0tect service ready at {url}',flush=True)
            renew = asyncio.create_task(app.listeners.renew_loop())
            try:
                await stop.wait()
            finally:
                renew.cancel()
                await asyncio.gather(renew,return_exceptions=True)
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
