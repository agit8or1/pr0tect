"""Isolated persistence, public data, control-plane policy and real private TLS forwarding."""
import asyncio
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_live
from pr0tect import intel_feeds as feeds, patches
from pr0tect.gateway_settings import Settings
from pr0tect.intelligence import Intelligence, POLICY, PROVIDER
from pr0tect.profile import Invalid


class Records(unittest.TestCase):
    def test_atomic_and_revision(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        feeds.init(folder)
        key='CVE-2024-23897'
        item=(key,'Jenkins advisory','2024-01-01',9.2,dict(affected=[dict(product='Jenkins',vendor='test',
                    versions=[dict(version='2.1.0',status='affected')])]))
        feeds.store(folder,'cve',[item],'one')
        with self.assertRaises(Invalid):
            feeds.store(folder,'cve',[item,(None,'invalid','',None,{})],'two')
        self.assertEqual(feeds.inspect_db(folder)['cve']['digest'],'one')
        self.assertEqual(feeds.search(folder,'cve','Jenkins',critical=True)[0]['id'],key)
        comp=feeds.components(dict(product='Jenkins',vendor='test',version='2.1.0',sbom={'packages':[{'name':'Other'}]}))
        result=feeds.correlate(folder,{'test':dict(components=comp)})
        self.assertEqual(result[0]['status'],'affected')
        feeds.store(folder,'cve',[(key,'Revised','2024-01-02',9.2,{})],'three')
        self.assertEqual(feeds.search(folder,'cve','Jenkins'),[])
        self.assertEqual(len(feeds.detail(folder,'cve',key)[0]['history']),1)
        feeds.verify_db(folder)

    def test_pack_tamper(self):
        raw=Path(patches.__file__).with_name('managed_pack.json').read_bytes()
        with self.assertRaises(Invalid):
            patches.read_pack(raw.replace(b'/.env',b'/other'))
        for rule in patches.load_pack()['rules']:
            self.assertEqual(patches.isolated(rule)['controls'],6)


class Live(unittest.IsolatedAsyncioTestCase):
    send=test_live.LiveProtection.send
    enable=test_live.LiveProtection.enable
    request=test_live.LiveProtection.request

    async def asyncSetUp(self):
        await test_live.LiveProtection.asyncSetUp(self)
        self.app=SimpleNamespace(listeners=self.routes,settings=Settings(self.routes.folder))
        self.routes.settings=self.app.settings
        self.i=Intelligence(self.app,self.routes.folder)
        self.routes.settings.intelligence=self.i
        self.cfg['rate']=500
        await self.enable()

    async def call(self,action,**data):
        return await self.i.request(action,data,'reviewer')

    async def get(self,path):
        return await self.send(f'GET {path} HTTP/1.1\r\nHost: app.example\r\n\r\n'.encode())

    async def test_approval(self):
        await self.call('propose',service='portal',name='dotenv')
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'pending')
        await self.call('decision',name=key,op='monitor')
        self.assertIn(b'200 OK',await self.get('/.env'))
        self.assertEqual(len(self.received),1)
        with self.assertRaises(Invalid):
            await self.call('decision',op='block',name=key)
        await self.call('decision',op='false-positive',name=key)
        self.assertEqual(r['state'],'retired')

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Requires native CRS')
    async def test_automatic_limits_and_rollback(self):
        p=dict(POLICY,mode='block',human=False,template='dotenv',samples=100,hours=1)
        await self.call('policy',service='portal',policy=p)
        await self.call('propose',service='portal',name='dotenv')
        key,r=next(iter(self.i.state['rules'].items()))
        self.assertEqual(r['state'],'monitor')
        for n in range(100):
            self.assertIn(b'200 OK',await self.get('/ordinary/'+str(n)))
        self.assertEqual(len(self.received),100)
        await self.i.supervise()
        self.assertEqual(r['state'],'monitor')
        # Advance only the synthetic observation clock.
        self.i.tallies[key]['start']-=3601
        await self.i.supervise()
        self.assertEqual(r['state'],'block')
        self.received.clear()
        self.assertIn(b'403',await self.get('/.env'))
        self.assertFalse(self.received)
        self.assertIn(b'200 OK',await self.get('/safe'))
        self.origin_reply=b'HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n'
        await self.i.supervise()
        self.assertEqual(r['state'],'monitor')
        del self.origin_reply
        self.assertIn(b'200 OK',await self.get('/.env'))
        await self.call('suspend',value=True)
        self.assertTrue(self.i.state['suspend'])

    async def test_models(self):
        await self.call('provider',config=dict(PROVIDER,provider='openai',model='first',reviewer='second',
                                        enabled=True,price=1,budget=2),token='test-credential')
        sent=[]
        def provider(model,prompt,cfg,token):
            sent.append(prompt)
            return dict(template='git-config',method='GET') if model=='first' else dict(approve=True)
        with patch.object(self.i,'provider',side_effect=provider):
            await self.call('generate',service='portal',name='git-config')
            with self.assertRaises(Invalid):
                await self.call('generate',service='portal',name='dotenv')
        self.assertEqual(len(sent),2)
        self.assertNotIn('app.example',str(sent))
        self.assertNotIn('test-credential',json.dumps(self.i.view()))
        rule=next(iter(self.i.state['rules'].values()))
        self.assertEqual(rule['state'],'pending')
        with self.assertRaises(Invalid):
            await self.i.promote(rule,'scheduler',True)

    async def test_local_provider_transport(self):
        import http.client
        observed=[]
        async def reply(reader,writer):
            headers=await reader.readuntil(b'\r\n\r\n')
            length=int(headers.split(b'Content-Length: ')[1].splitlines()[0])
            payload=json.loads(await reader.readexactly(length))
            observed.append((headers,payload))
            result=(dict(template='dotenv',method='ANY') if len(observed)==1 else dict(approve=True))
            body=json.dumps(dict(choices=[dict(message=dict(content=json.dumps(result)))])).encode()
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
            await writer.drain()
            writer.close()
        server=await asyncio.start_server(reply,'127.0.0.1',0)
        self.addCleanup(server.close)
        connection=http.client.HTTPConnection
        def connect(host,port,timeout):
            self.assertEqual((host,port),('127.0.0.1',11434))
            return connection(host,server.sockets[0].getsockname()[1],timeout=timeout)
        await self.call('provider',config=dict(PROVIDER,enabled=True,model='local-a',reviewer='local-b'))
        with patch.object(http.client,'HTTPConnection',side_effect=connect):
            await self.call('generate',service='portal',name='dotenv')
        self.assertEqual([data['model'] for _,data in observed],['local-a','local-b'])
        for headers,data in observed:
            self.assertTrue(headers.startswith(b'POST /v1/chat/completions '))
            self.assertNotIn(b'Authorization:',headers)
            self.assertNotIn('app.example',json.dumps(data))
        self.assertEqual(next(iter(self.i.state['rules'].values()))['state'],'pending')

    async def test_jobs(self):
        await self.call('schedule',name='kev',op='pause')
        await self.call('schedule',name='nvd',op='save',interval=3600)
        self.i.state['jobs']['cve']['running']=True
        self.i.save()
        restored=Intelligence(self.app,self.routes.folder)
        jobs=restored.state['jobs']
        self.assertTrue(jobs['kev']['paused'])
        self.assertFalse(jobs['cve']['running'])
        self.assertEqual(jobs['nvd']['interval'],3600)
        with patch.object(restored,'job',side_effect=OSError):
            await restored.run('epss')
        self.assertTrue(jobs['epss']['error'])
        self.assertIsNone(jobs['epss']['last'])
