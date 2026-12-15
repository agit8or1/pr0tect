"""Private integration fixtures. No hypervisor, appliance or native mailbox claims."""
import asyncio
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import tempfile
import unittest
from unittest.mock import patch, AsyncMock, Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pr0tect import live, migration, restrictions, admin_security
from pr0tect.profile import Invalid
from pr0tect.publisher import public
from sign_review import prepare
from relay_continuity import exercise


class RoadmapFeatures(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch.object(live,'PRIVATE',(ipaddress.ip_network('127.0.0.0/8'),)))
        self.temp=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.routes=live.Routes('127.0.0.1',self.temp/'listeners')
        self.addAsyncCleanup(self.routes.close)
        self.routes.security=admin_security.Security(self.temp/'geo')
        self.routes.security.apply(dict(revision=self.routes.security.policy.revision,
            config=dict(admin_security.DEFAULT,mapping='127.0.0.0/8,US')),'127.0.0.1')
        c=dict(name='private',kind='tcp',host='app.example',port=19443,address='127.0.0.2',
               upstream=443,identity='app.example',allow='127.0.0.1',deny='',rate=60,methods='GET',
               path='/',cert='',key='',ca='')
        self.item=live.Listener(c,self.routes.bind,activity=self.routes.activity)
        self.routes.items['private']=self.item
        self.item.routes=self.routes
        self.item.record('127.0.0.1','forwarded','Origin connected')

    async def command(self,action,session=b'one',**fields):
        raw=json.dumps(dict(fields,name='private',expected=self.item.version)).encode()
        return await self.routes.request(action+'-restriction',raw,session=session)

    async def preview(self,countries='US',networks=''):
        result=await self.command('preview',countries=countries,networks=networks,minutes=5)
        self.assertEqual(result['matches'],1)
        self.assertFalse(self.item.source_denial('127.0.0.1'))
        return result['ticket']

    async def test_reject_approve_restart_rollback(self):
        ticket=await self.preview()
        self.assertIn('error',await self.command('approve',session=b'two',ticket=ticket))
        self.assertNotIn('error',await self.command('reject',ticket=ticket))
        self.assertIn('error',await self.command('approve',ticket=ticket))
        ticket=await self.preview()
        self.assertNotIn('error',await self.command('approve',ticket=ticket))
        self.assertEqual(self.item.source_denial('127.0.0.1'),'Country restriction')
        restored=live.Routes(self.routes.bind,self.routes.folder)
        restored.security=self.routes.security
        await restored.restore()
        self.assertFalse(restored.items['private'].admit('127.0.0.1'))
        self.assertNotIn('error',await self.command('rollback'))
        self.assertTrue(self.item.admit('127.0.0.1'))

    async def test_expiry_and_failed_save(self):
        ticket=await self.preview('', '127.0.0.1')
        with patch.object(self.routes,'save',side_effect=OSError):
            self.assertIn('error',await self.command('approve',ticket=ticket))
        self.assertTrue(self.item.admit('127.0.0.1'))
        ticket=await self.preview('','127.0.0.1')
        await self.command('approve',ticket=ticket)
        self.assertEqual(self.item.source_denial('127.0.0.1'),'Reputation list')
        with patch.object(restrictions.time,'time',return_value=self.item.restriction.end):
            self.assertTrue(self.item.admit('127.0.0.1'))
        self.routes.retire_restriction(self.item,False)
        self.assertIsNone(self.item.restriction)

    async def test_companion_requires_open_parent_and_recovers(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self,transport):
                self.transport=transport
            def datagram_received(self,data,peer):
                self.transport.sendto(data,peer)
        loop=asyncio.get_running_loop()
        origin,_=await loop.create_datagram_endpoint(Echo,local_addr=('127.0.0.2',0))
        self.addCleanup(origin.close)
        udp=live.Listener(dict(self.item.c,kind='rdudp',name='udp',upstream=3391),self.routes.bind)
        udp.routes=self.routes
        udp.c.update(upstream=origin.get_extra_info('sockname')[1],port=0)
        await udp.start()
        self.addAsyncCleanup(udp.stop)
        dest=udp.server.get_extra_info('sockname')
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            await loop.sock_sendto(sock,b'before',dest)
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(loop.sock_recv(sock,100),0.08)
            self.item.server=Mock(wait_closed=AsyncMock())
            reply=await self.routes.request('application-observe',json.dumps(dict(name='private',
                expected=self.item.version,action='start',previous=None,build='10.0',client='10.1')).encode())
            self.assertEqual(reply['observation']['transport']['udp_sent'],0)
            self.item.paths['127.0.0.1']={object()}
            await loop.sock_sendto(sock,b'during',dest)
            self.assertEqual(await asyncio.wait_for(loop.sock_recv(sock,100),2),b'during')
            self.item.paths.clear()
            await loop.sock_sendto(sock,b'after',dest)
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(loop.sock_recv(sock,100),0.08)
            self.assertFalse(udp.companion.paths)
            counts=self.item.observation.snapshot()['transport']
            self.assertEqual((counts['udp_sent'],counts['udp_received']),(1,1))

    async def test_end_to_end_stream(self):
        self.assertTrue((await exercise(1))['reconnected'])

    def test_encrypted_transfer_inactive_and_authenticated(self):
        path=self.temp/'backup'
        password=secrets.token_urlsafe()
        self.routes.save(self.item,True)
        migration.backup(self.routes.folder,path,password,self.routes.bind)
        self.assertNotIn(b'app.example',path.read_bytes())
        new=self.temp/'restore'
        with self.assertRaises(Invalid):
            migration.restore(new,path,password+'x',self.routes.bind)
        self.assertFalse(new.exists())
        migration.restore(new,path,password,self.routes.bind)
        self.assertFalse(json.loads((new/'private.json').read_bytes())['enabled'])
        with self.assertRaises(Invalid):
            migration.restore(new,path,password,self.routes.bind)

    def test_offline_roles_cannot_self_approve(self):
        signer=Ed25519PrivateKey.generate()
        reviewer=Ed25519PrivateKey.generate()
        candidate={'revision':'a'*40}
        args=dict(signature=prepare(candidate,signer)['build_signature'],findings=b'fixture',
                  result='findings-open',publisher=public(signer))
        with self.assertRaises(Invalid):
            prepare(candidate,signer,**args)
        self.assertEqual(prepare(candidate,reviewer,**args)['assessment']['result'],'findings-open')
