"""Isolated managed gateway socket and role checks."""
import asyncio
from contextlib import closing
import json
import ssl
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pr0tect import managed, live, operators
from pr0tect.customers import BASE, Customers
from pr0tect.management import Sessions
from pr0tect.transport import Refused
import test_fabric
import test_live


class Tenants(unittest.IsolatedAsyncioTestCase):
    add=test_fabric.Shared.add
    second=test_fabric.Shared.second
    call=test_fabric.Shared.call
    tenant=test_fabric.Shared.tenant
    request=test_fabric.Shared.request

    async def asyncSetUp(self):
        await test_live.LiveProtection.asyncSetUp(self)
        folder=self.routes.folder
        def config(app,path):
            app.authorization=Sessions(path/'operators.sqlite')
            app.address='127.0.0.1'
            with closing(operators.connect(app.authorization.db)) as db,db:
                for name in ['root','alice','audit','operator','security']:
                    db.execute("INSERT INTO operators(tenant,name,role,salt,verifier,seed,last_step) VALUES('management',?,'admin',X'00',X'00',X'00',0)",(name,))
        with patch.object(managed,'configure',config),patch.object(managed,'installed',return_value=None):
            app=managed.GatewayAdmin(folder,folder)
        app.url='https://localhost:8787'
        self.app=app
        app.listeners=self.routes
        self.routes.customers=app.customers
        await self.tenant('a')
        await self.tenant('b')
        for u,r in [('alice','customer'),('audit','auditor'),('operator','operator'),('security','security')]:
            app.customers.assign(u,r,['a'],'root')

    async def api(self,user,action,**fields):
        headers=[(b'origin',self.app.url.encode()),(b'x-pr0tect-session',self.app.token.encode()),
                 (b'content-type',b'application/json')]
        head=SimpleNamespace(method=b'POST',target=('/api/'+action).encode(),headers=headers)
        return json.loads((await self.app.route(SimpleNamespace(head=head,operator=user,body=json.dumps(fields).encode())))[1])

    async def test_isolation_policy_restart(self):
        a=await self.add(dict(self.cfg,route=dict(network='a')))
        b=await self.add(dict(await self.second(),route=dict(network='b')))
        self.received.clear()
        self.extra=0
        self.assertTrue((await self.call(a)).endswith(b'ok'))
        self.assertEqual(self.extra,0)
        self.assertTrue((await self.call(b)).endswith(b'second'))
        self.assertEqual(len(self.received),1)
        view=await self.api('alice','customers/read')
        self.assertEqual(set(view['customers']),{'a'})
        self.assertNotIn(b.c['host'],json.dumps(view))
        self.assertEqual({r['service'] for r in view['events']},{a.c['name']})
        for action in ('live/status','settings/read','history','software/install','intelligence/read','security/save'):
            with self.assertRaises(Refused):
                await self.api('alice',action)
        for user,name in [('alice','second'),('audit','portal'),('operator','portal')]:
            with self.assertRaises(Refused):
                await self.api(user,'customers/service',tenant='a',service=name,value=BASE)
        policy=self.app.customers.layers(b)
        await self.api('security','customers/service',tenant='a',service='portal',value=dict(BASE,deny='127.0.0.1'))
        self.assertEqual(policy,self.app.customers.layers(b))
        self.assertIn(b'403',await self.call(a))
        self.assertIn(b'second',await self.call(b))
        self.assertEqual((len(self.received),self.extra),(1,2))
        await self.api('security','customers/service',tenant='a',service='portal',value=BASE)
        version=next(v['id'] for v in view['versions'] if v['kind']=='customer')
        await self.api('root','customers/customer',tenant='a',value=dict(view['customers']['a'],enabled=False))
        self.app.customers=Customers(self.app,self.routes.folder)
        self.assertIn(b'403',await self.call(a))
        self.assertIn(b'second',await self.call(b))
        self.assertEqual((len(self.received),self.extra),(1,3))
        await self.api('root','customers/rollback',id=version)
        self.assertTrue((await self.call(a)).endswith(b'ok'))
        self.assertEqual((len(self.received),self.extra),(2,3))

    async def test_sni_passthrough(self):
        pairs=[]
        for name in ('a','b'):
            origin=dict(host=name+'.example',cert='',key='',ca='')
            context,_,_=live.contexts(origin)
            async def reply(reader,writer,tag=name):
                if await reader.read(16):
                    writer.write(tag.encode())
                writer.close()
            server=await asyncio.start_server(reply,'127.0.0.3',0,ssl=context)
            self.addCleanup(server.close)
            service=await self.add(dict(self.cfg,host=origin['host'],name=name,kind='tcp',cert='',ca='',key='',
                address='127.0.0.3',upstream=server.sockets[0].getsockname()[1],route=dict(network=name,dispatch='sni')))
            pairs.append((service,ssl.create_default_context(cadata=origin['cert'])))
        for service,trust in pairs:
            reader,writer=await asyncio.open_connection(service.bind,service.c['port'],ssl=trust,server_hostname=service.c['host'])
            writer.write(b'connection')
            self.assertEqual(await asyncio.wait_for(reader.read(16),3),service.c['name'].encode())
            writer.close()
            with self.assertRaises((OSError,ssl.SSLError)):
                await asyncio.open_connection(service.bind,service.c['port'],ssl=trust,server_hostname='unknown.example')
