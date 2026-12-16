"""Real loopback sockets with distinct trust anchors. No deployment or public DNS."""
import asyncio
import json
import socket
import ssl
import unittest
from unittest.mock import patch
import test_live
from pr0tect import live


class Shared(unittest.IsolatedAsyncioTestCase):
    asyncSetUp=test_live.LiveProtection.asyncSetUp
    request=test_live.LiveProtection.request

    async def add(self, config):
        result=await self.request('test',**config)
        self.assertNotIn('error',result)
        result=await self.request('enable',ticket=result['ticket'])
        self.assertNotIn('error',result)
        return self.routes.items[config['name']]

    async def tenant(self,name,address='127.0.0.1',network='127.0.0.0/8'):
        result=await self.request('network-add',name=name,tenant=name,network=network,
                                  interface='lo',address=address,public='')
        self.assertNotIn('error',result)

    async def call(self,item,host=None,path='/',sni=None):
        ctx=ssl.create_default_context(cadata=item.c['cert'])
        reader,writer=await asyncio.open_connection(item.bind,item.c['port'],ssl=ctx,
                              server_hostname=sni or item.c['host'])
        try:
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {host or item.c['host']}\r\n\r\n".encode())
            return await asyncio.wait_for(reader.read(65536),4)
        finally:
            writer.close()

    async def second(self):
        async def serve(reader,writer):
            if await reader.read(16384):
                self.extra+=1
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond')
                await writer.drain()
            writer.close()
        origin=dict(host='origin.example',cert='',key='',ca='')
        front,_,_=live.contexts(origin)
        self.extra=0
        server=await asyncio.start_server(serve,'127.0.0.3',0,ssl=front)
        self.addCleanup(server.close)
        return dict(self.cfg,name='second',host='second.example',address='127.0.0.3',
                    ca=origin['cert'],upstream=server.sockets[0].getsockname()[1])

    async def test_invalid_network(self):
        bad=await self.request('network-add',name='a',tenant='a',network=' , ',
                               interface='lo',address='127.0.0.1',public='')
        self.assertIn('error',bad)
        await self.tenant('a')
        for field,value in [('interface',''),('network',' '),('address','203.0.113.1')]:
            with patch.dict(self.routes.fabric.contexts['a'],{field:value}):
                with self.assertRaises(live.Invalid):
                    self.routes.fabric.context('a')

    async def test_shared(self):
        await self.tenant('a')
        await self.tenant('b')
        a=await self.add(dict(self.cfg,route=dict(network='a')))
        b=await self.add(dict(await self.second(),route=dict(network='b')))
        self.assertIs(a.server,b.server)
        self.received.clear()
        self.extra=0
        self.assertIn(b'200 OK',await self.call(a))
        self.assertTrue((await self.call(b)).endswith(b'second'))
        self.assertIn(b'421',await self.call(a,host=b.c['host']))
        with self.assertRaises((ConnectionError,ssl.SSLError)):
            await self.call(b,sni='absent.example')
        self.assertEqual((len(self.received),self.extra),(1,1))
        self.assertIn('error',await self.request('test',**dict(self.cfg,name='wrong',route=dict(network='b'))))
        await self.request('stop',name='portal')
        self.assertIn(b'second',await self.call(b))
        await self.routes.close()
        restored=live.Routes(self.routes.bind,self.routes.folder,self.filter)
        self.addAsyncCleanup(restored.close)
        await restored.restore()
        self.assertFalse(restored.failed)
        self.assertIn(b'second',await self.call(b))

    async def test_paths_never_fall_through(self):
        a=await self.add(self.cfg)
        b=await self.add(dict(await self.second(),host=a.c['host'],route=dict(prefix='/admin')))
        self.assertIn(b'second',await self.call(a,path='/admin/child'))
        self.assertTrue((await self.call(a,path='/administrator')).endswith(b'ok'))
        self.assertIn('error',await self.request('test',**dict(self.cfg,name='duplicate')))
        await self.request('stop',name='second')
        self.received.clear()
        self.assertIn(b'421',await self.call(a,path='/admin'))
        self.assertFalse(self.received)

    async def test_weighted(self):
        alt=dict(address='127.0.0.2',port=self.cfg['upstream'],weight=2)
        # Distinct origin addresses, using the same private TLS backend identity.
        cfg=dict(self.cfg,address='127.0.0.3',route=dict(algorithm='weighted',servers=[alt]))
        a=await self.add(cfg)
        self.assertFalse(a.pool.nodes[0]['healthy'])
        self.assertIn(b'200 OK',await self.call(a))
        a.pool.nodes[0]['healthy']=True
        self.assertEqual(sum(a.pool.select(True) is a.pool.nodes[1] for _ in range(9)),6)
        self.assertEqual(sum(a.pool.select(False) is a.pool.nodes[1] for _ in range(8)),4)

    async def test_network_denial(self):
        await self.tenant('limited',network='127.0.0.9')
        item=await self.add(dict(self.cfg,route=dict(network='limited')))
        self.received.clear()
        self.assertIn(b'403',await self.call(item))
        self.assertFalse(self.received)
        self.assertIn('error',await self.request('network-remove',name='limited'))

    async def test_vips_and_private_rd_pairs(self):
        # The kernel routes 127/8 over lo. Supply a second test alias without touching host interfaces.
        addresses=[dict(interface='lo',address=ip) for ip in ('127.0.0.1','127.0.0.4')]
        self.enterContext(patch.object(live.fabric,'interfaces',return_value=addresses))
        await self.tenant('a')
        await self.tenant('b','127.0.0.4')
        a=await self.add(dict(self.cfg,route=dict(network='a')))
        b=await self.add(dict(await self.second(),route=dict(network='b')))
        self.assertIsNot(a.server,b.server)
        self.assertTrue((await self.call(a)).endswith(b'ok'))
        self.assertTrue((await self.call(b)).endswith(b'second'))
        port=test_live.free_port()
        upstream=test_live.free_port()
        async def echo(reader,writer):
            try:
                while chunk:=await reader.read(32):
                    writer.write(chunk)
                    await writer.drain()
            finally:
                writer.close()
        for ip in ('127.0.0.2','127.0.0.3'):
            listener=await asyncio.start_server(echo,ip,upstream)
            self.addCleanup(listener.close)
        original=asyncio.open_connection
        async def remap(host,p,**kwargs):
            return await original(host,upstream if p==443 else p,**kwargs)
        self.enterContext(patch.object(asyncio,'open_connection',remap))
        loop=asyncio.get_running_loop()
        client=self.enterContext(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        client.bind(('127.0.0.1',0))
        client.setblocking(False)
        pairs=[]
        for name,ip in [('a','127.0.0.2'),('b','127.0.0.3')]:
            origin=self.enterContext(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            origin.setblocking(False)
            origin.bind((ip,3391))
            payload=dict(name='rd'+name,network=name,host='rd.example',address=ip,allow='127.0.0.0/8',
                         deny='',rate=30,tcp=port,udp=port)
            denied=await self.request('rd-test',**dict(payload,allow='0.0.0.0/0'))
            self.assertIn('error',denied)
            preview=await self.request('rd-test',**payload)
            self.assertIn('ticket',preview,preview)
            result=await self.request('rd-enable',ticket=preview['ticket'])
            self.assertNotIn('error',result)
            tcp=self.routes.items['rd'+name]
            udp=self.routes.items['rd'+name+'-udp']
            self.assertIs(udp.parent_for(),tcp)
            self.assertIsNone(udp.parent_for('127.0.0.1'))
            reader,writer=await original(tcp.bind,port)
            writer.write(name.encode())
            self.assertEqual(await asyncio.wait_for(reader.read(10),2),name.encode())
            self.assertIs(udp.parent_for('127.0.0.1'),tcp)
            self.addCleanup(writer.close)
            pairs.append((origin,(tcp.bind,port),name.encode()))
        # Both active tenants see the same client IP and UDP source port.
        for origin,destination,label in pairs+pairs:
            await loop.sock_sendto(client,label,destination)
            body,peer=await asyncio.wait_for(loop.sock_recvfrom(origin,16),2)
            self.assertEqual(body,label)
            await loop.sock_sendto(origin,label+b'-reply',peer)
            self.assertEqual(await asyncio.wait_for(loop.sock_recvfrom(client,16),2),
                             (label+b'-reply',destination))

    async def test_real_weighted_distribution_and_failover(self):
        cert=dict(host='pool.example',cert='',key='',ca='')
        context,_,_=live.contexts(cert)
        endpoints=[]
        for label in ('a','b'):
            async def reply(reader,writer,token=label):
                try:
                    if await reader.read(4096):
                        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n'+token.encode())
                        await writer.drain()
                finally:
                    writer.close()
            server=await asyncio.start_server(reply,'127.0.0.2',0,ssl=context)
            self.addCleanup(server.close)
            endpoints.append(server)
        a,b=[s.sockets[0].getsockname()[1] for s in endpoints]
        item=await self.add(dict(self.cfg,identity=cert['host'],ca=cert['cert'],upstream=a,
                       route=dict(algorithm='weighted',weight=2,servers=[dict(address='127.0.0.2',port=b,weight=1)])))
        bodies=[(await self.call(item))[-1:] for _ in range(6)]
        self.assertEqual(bodies,[b'a',b'a',b'b']*2)
        endpoints[0].close()
        await endpoints[0].wait_closed()
        await item.probe()
        self.assertEqual([(await self.call(item))[-1:] for _ in range(4)],[b'b']*4)

    async def test_exact_only_and_restore(self):
        item=await self.add(dict(self.cfg,route=dict(prefix='/ok',exact=True)))
        self.received.clear()
        self.assertIn(b'404',await self.call(item,path='/ok/subpath'))
        self.assertFalse(self.received)
        self.assertIn(b'200 OK',await self.call(item,path='/ok?view=x'))
        self.assertEqual(len(self.received),1)
        await self.routes.close()
        other=live.Routes(self.routes.bind,self.routes.folder,self.filter)
        self.addAsyncCleanup(other.close)
        await other.restore()
        self.assertIn(b'404',await self.call(item,path='/ok/subpath'))
        self.assertIn(b'200 OK',await self.call(item,path='/ok'))

    async def test_transfer_requires_matching_tenant(self):
        import secrets
        from pr0tect import migration
        await self.tenant('west')
        a=await self.add(dict(self.cfg,route=dict(network='west')))
        b=await self.add(dict(await self.second(),route=dict(network='west')))
        folder=self.routes.folder
        backup=folder/'encrypted'
        password=secrets.token_urlsafe()
        await asyncio.to_thread(migration.backup,folder,backup,password,self.routes.bind)
        self.assertNotIn(a.c['host'].encode(),backup.read_bytes())
        target=folder/'restore'
        registry=live.Routes(self.routes.bind,target,self.filter)
        self.addAsyncCleanup(registry.close)
        ctx=self.routes.fabric.context('west')
        registry.fabric.change('network-add',dict(ctx,tenant='east'))
        with self.assertRaises(live.Invalid):
            await asyncio.to_thread(migration.restore,target,backup,password,self.routes.bind)
        self.assertFalse(list(target.glob('*.json')))
        registry.fabric.change('network-remove',dict(name='west'))
        registry.fabric.change('network-add',ctx)
        count=await asyncio.to_thread(migration.restore,target,backup,password,self.routes.bind)
        self.assertEqual(count,2)
        await registry.restore()
        self.assertEqual(set(registry.items),{a.c['name'],b.c['name']})
        self.assertFalse(any(service.server for service in registry.items.values()))
