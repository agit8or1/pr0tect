"""Real TLS sockets, local disposable origin and no external connections."""
import asyncio
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch, AsyncMock, Mock

from pr0tect import live


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


class LiveProtection(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch.object(live,'PRIVATE',(ipaddress.ip_network('127.0.0.0/8'),)))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.filter = Mock(available=True, blocked=AsyncMock(return_value=False))
        self.routes = live.Routes('127.0.0.1',folder,self.filter)
        self.routes.renewed = folder / "renewed"
        self.addAsyncCleanup(self.routes.close)
        origin = dict(host='origin.example',cert='',key='',ca='')
        ctx,_,_ = live.contexts(origin)
        self.received = []
        async def serve(reader, writer):
            try:
                req = await reader.read(16384)
                if req:
                    self.received.append(req)
                    if hasattr(self,'origin_reply'):
                        writer.write(self.origin_reply)
                    else:
                        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' if req.startswith(b'GET ') or getattr(self,'http_only',False) else req)
                    await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(serve,'127.0.0.2',0,ssl=ctx)
        self.addCleanup(server.close)
        self.cfg = dict(name='portal',kind='https',host='app.example',port=free_port(),address='127.0.0.2',
            upstream=server.sockets[0].getsockname()[1],identity='origin.example',allow='127.0.0.1',
            deny='',rate=50,methods='GET HEAD',path='/health',cert='',key='',ca=origin['cert'])

    async def request(self, action, **data):
        return await self.routes.request(action,json.dumps(data).encode())

    async def enable(self):
        review = await self.request('test',**self.cfg)
        self.assertIn('ticket',review,review.get('error'))
        self.assertFalse(self.routes.items)
        result = await self.request('enable',ticket=review['ticket'])
        self.assertNotIn('error',result)
        self.assertIn('error',await self.request('enable',ticket=review['ticket']))
        self.assertNotIn('PRIVATE KEY',json.dumps(result))
        cert = await self.request('certificate',name='portal')
        self.trust = ssl.create_default_context(cadata=cert['pem'])
        self.received.clear()

    async def send(self, data):
        reader, writer = await asyncio.open_connection('127.0.0.1',self.cfg['port'],ssl=self.trust,
                                                       server_hostname='app.example')
        try:
            writer.write(data)
            await writer.drain()
            return await asyncio.wait_for(reader.read(16384),3)
        finally:
            writer.close()

    async def test_empty_and_origin_tests_do_not_generate_traffic(self):
        self.assertEqual(self.routes.snapshot()['services'],[])
        await self.enable()
        result = await self.request('probe',name='portal')
        self.assertEqual(result['services'][0]['counts'],dict(forwarded=0,blocked=0,errors=0,waf=0))
        self.assertEqual(result['services'][0]['active'],0)

    async def test_forward_block_and_restart(self):
        await self.enable()
        request = b'GET /home HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-For: spoofed\r\n\r\n'
        self.assertIn(b'200 OK',await self.send(request))
        self.assertNotIn(b'spoofed',self.received[0])
        for old,new in [(b'GET',b'DELETE'),(b'/home',b'/../'),(b'app.example',b'wrong.example')]:
            self.assertIn(b'HTTP/1.1 4',await self.send(request.replace(old,new)))
        self.assertEqual(len(self.received),1)
        self.assertEqual(self.routes.snapshot()['services'][0]['counts']['blocked'],3)
        await self.routes.close()
        restored = live.Routes(self.routes.bind,self.routes.folder,self.filter)
        restored.renewed = self.routes.renewed
        self.addAsyncCleanup(restored.close)
        await restored.restore()
        self.assertIn(b'200 OK',await self.send(request))
        self.assertIn('error',await restored.request('remove',b'{"name":"portal"}'))
        await restored.request('stop',b'{"name":"portal"}')
        await restored.restore()
        self.assertFalse(restored.snapshot()['services'][0]['running'])
        await restored.request('remove',b'{"name":"portal"}')
        self.assertFalse(restored.items)

    async def test_edit_stopped_only_and_keep_key(self):
        await self.enable()
        self.assertIn('error',await self.request('revise',**self.cfg))
        await self.request('stop', name='portal')
        change = dict(self.cfg,methods='GET',ca='')
        review = await self.request('revise',**change)
        self.assertIn('ticket',review)
        await self.request('enable',ticket=review['ticket'])
        self.assertIn(b'200',await self.send(b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'))
        self.assertIn(b'403',await self.send(b'HEAD / HTTP/1.1\r\nHost: app.example\r\n\r\n'))

    async def test_enforcement_precedes_origin(self):
        await self.enable()
        self.filter.blocked.return_value = True
        req = b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'
        self.assertIn(b'403',await self.send(req))
        self.filter.blocked.side_effect = live.Refused(503)
        self.assertIn(b'503',await self.send(req))
        self.assertFalse(self.received)

    async def test_relay(self):
        self.cfg['kind']='tls'
        await self.enable()
        self.assertEqual(await self.send(b'hello'),b'hello')

    async def test_rate_and_deny(self):
        self.cfg['rate']=1
        await self.enable()
        req = b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'
        self.assertIn(b'200',await self.send(req))
        self.assertIn(b'403',await self.send(req))
        self.assertEqual(len(self.received),1)
        self.cfg['deny']='127.0.0.1'
        self.assertFalse(live.Listener(self.cfg,'127.0.0.1').admit('127.0.0.1'))

    async def test_reject_invalid_destinations_and_trust(self):
        for change in (dict(address='127.0.0.1'),dict(address='203.0.113.5'),dict(port=8787),
                       dict(allow=''),dict(ca=''),dict(identity='wrong.example'),dict(key='bad')):
            self.assertIn('error',await self.request('test',**dict(self.cfg,**change)))
        self.assertFalse(self.routes.items)
        self.assertFalse(self.received)

    async def test_certificate_reload_keeps_socket_and_rejects_wrong_key(self):
        await self.enable()
        listener = self.routes.items['portal']
        server = listener.server
        self.routes.renewed = self.routes.folder/'renewed'
        self.routes.renewed.mkdir()
        path = self.routes.renewed/'portal.pem'
        original = listener.status()['fingerprint']
        new = dict(host='app.example')
        live.generate(new)
        path.write_text(new['cert']+new['key'])
        self.routes.refresh_certificate(listener,True)
        changed = listener.status()['fingerprint']
        self.assertNotEqual(original,changed)
        self.assertIs(server,listener.server)
        self.trust = ssl.create_default_context(cadata=new['cert'])
        request = b'GET / HTTP/1.1\r\nHost: app.example\r\n\r\n'
        self.assertIn(b'200 OK',await self.send(request))
        wrong = dict(host='wrong.example')
        live.generate(wrong)
        for bad in [wrong['cert']+wrong['key'],new['cert']+wrong['key'],'broken']:
            path.write_text(bad)
            self.routes.refresh_certificate(listener,True)
            self.assertIn('rejected',listener.renewal)
            self.assertEqual(listener.status()['fingerprint'],changed)
            self.assertIn(b'200 OK',await self.send(request))

    async def test_tcp_private_stream(self):
        async def reply(reader,writer):
            writer.write(b'connected')
            await writer.drain()
            try:
                writer.write(await reader.read(32))
                await writer.drain()
            except ConnectionResetError:
                pass
            writer.close()
        server = await asyncio.start_server(reply,'127.0.0.2',0)
        self.addCleanup(server.close)
        self.cfg.update(kind='tcp',upstream=server.sockets[0].getsockname()[1],ca='')
        self.assertIn('error',await self.request('test',**dict(self.cfg,allow='0.0.0.0/0')))
        review = await self.request('test',**self.cfg)
        await self.request('enable',ticket=review['ticket'])
        from pr0tect.service_checks import Observation
        observation=Observation('rd','1.2','2.3','test')
        self.routes.items['portal'].observation=observation
        reader,writer = await asyncio.open_connection('127.0.0.1',self.cfg['port'])
        self.assertEqual(await reader.readexactly(9),b'connected')
        writer.write(b'hello')
        self.assertEqual(await reader.readexactly(5),b'hello')
        writer.close()
        self.assertIsNone(self.routes.snapshot()['services'][0]['fingerprint'])
        self.assertEqual(observation.snapshot()['transport']['bidirectional'],1)

    async def test_udp_dns_allowed_and_invalid(self):
        class Resolver(asyncio.DatagramProtocol):
            def connection_made(self,transport):
                self.transport = transport

            def datagram_received(self,data,peer):
                self.transport.sendto(data[:2]+b'\x81\x83'+data[4:],peer)
        loop = asyncio.get_running_loop()
        server,_ = await loop.create_datagram_endpoint(Resolver,local_addr=('127.0.0.2',0))
        self.addCleanup(server.close)
        port = server.get_extra_info('sockname')[1]
        self.cfg.update(kind='dns',upstream=53,ca='')
        item = live.Listener(self.cfg,'127.0.0.1')
        item.c['upstream'] = port
        self.assertIn('DNS reply',await item.probe())
        await item.start()
        self.addAsyncCleanup(item.stop)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as cli:
            cli.setblocking(False)
            dest = ('127.0.0.1',item.c['port'])
            await loop.sock_sendto(cli,b'bad',dest)
            data = bytes.fromhex('123401000001000000000000')+b'\x03www\x07example\x00\x00\x01\x00\x01'
            await loop.sock_sendto(cli,data,dest)
            answer = await asyncio.wait_for(loop.sock_recv(cli,1024),3)
            self.assertEqual(answer[:4],bytes.fromhex('12348183'))
            self.assertEqual(item.counts,dict(forwarded=1,blocked=1,waf=0,errors=0))

    async def test_history_private_and_policy_hot_apply(self):
        await self.enable()
        self.assertFalse((await self.request('events'))['events'])
        item=self.routes.items['portal']
        server=item.server
        original=item.version
        req=b'GET /home?private=omit HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer omit\r\n\r\n'
        self.assertIn(b'200',await self.send(req))
        args=dict(name='portal',client='127.0.0.1',expected=original)
        with patch.object(self.routes,'save',side_effect=OSError):
            self.assertIn('error',await self.request('block',**args))
        self.assertEqual(item.version,original)
        self.assertEqual(item.deny,())
        self.assertNotIn('error',await self.request('block',**args))
        self.assertIn(b'403',await self.send(req))
        self.assertEqual(len(self.received),1)
        events=(await self.request('events'))['events']
        self.assertEqual([e['reason'] for e in events],['Network policy','Origin response'])
        self.assertNotIn('omit',json.dumps(events))
        self.assertNotIn('events',self.routes.snapshot())
        self.assertIn('error',await self.request('unblock',**args))
        self.assertIs(server,item.server)
        await self.routes.close()
        checkpoint=self.routes.activity.path.read_text()
        for sensitive in ('127.0.0.1','portal','omit'):
            self.assertNotIn(sensitive,checkpoint)
        restored=live.Routes(self.routes.bind,self.routes.folder,self.filter)
        restored.renewed = self.routes.renewed
        self.addAsyncCleanup(restored.close)
        await restored.restore()
        self.assertEqual(sum(h.get('blocked',0) for h in restored.activity.summary()['hours']),1)
        self.assertFalse(restored.activity.events)
        self.assertIn(b'403',await self.send(req))
        args['expected']=restored.items['portal'].version
        self.assertNotIn('error',await restored.request('unblock',json.dumps(args).encode()))
        self.assertIn(b'200',await self.send(req))

    async def test_policy_edits_preserve_listener_and_discard_stale_reviews(self):
        await self.enable()
        item=self.routes.items['portal']
        opts=dict(name='portal',expected=item.version,methods='GET POST',allow=item.c['allow'],deny='',rate=4)
        for bad in (dict(rate=0),dict(allow=''),dict(methods='PATCH'),dict(port=8787)):
            self.assertIn('error',await self.request('policy',**(opts|bad)))
        server=item.server
        self.assertNotIn('error',await self.request('policy',**opts))
        self.assertIs(item.server,server)
        self.assertEqual(item.c['rate'],4)
        self.assertIn('error',await self.request('policy',**opts))
        await self.request('stop',name='portal')
        review=await self.request('revise',**self.cfg)
        opts['expected']=item.version
        self.assertNotIn('error',await self.request('policy',**opts))
        self.assertIn('error',await self.request('enable',ticket=review['ticket']))

    async def test_history_bounded_and_hours_expire(self):
        activity=self.routes.activity
        with patch.object(live.time,'time',return_value=3600):
            for _ in range(1001):
                activity.record(self.cfg,'instance','127.0.0.1','blocked','WAF',403)
            self.assertEqual(len(activity.events),1000)
            self.assertEqual(activity.summary()['hours'][-1]['waf'],1001)
        with patch.object(live.time,'time',return_value=25*3600):
            self.assertFalse(any('waf' in h for h in activity.summary()['hours']))

    async def test_observation_counts_real_only_and_stops(self):
        await self.enable()
        service = self.routes.items['portal']
        base = dict(name='portal',expected=service.version)
        async def observe(op, **fields):
            return await self.routes.request('application-observe',
                json.dumps(dict(base,action=op,**fields)).encode())
        self.assertIsNone((await observe('read'))['observation'])
        args = dict(build='15.2.1',client='16.0',previous=None)
        first = (await observe('start',**args))['observation']
        self.assertIn('error',await observe('start',**args))
        await self.request('application-check',**base,product='exchange',build='15.2.1',client='16.0')
        self.assertEqual(first['workflows'],(await observe('read'))['observation']['workflows'])
        request=b'GET /owa/PRIVATE?secret=PRIVATE HTTP/1.1\r\nHost: app.example\r\nCookie: PRIVATE\r\n\r\n'
        self.assertIn(b'200 OK',await self.send(request))
        self.filter.blocked.return_value=True
        self.assertIn(b'403',await self.send(request))
        self.assertIn('error',await observe('stop',previous='stale'))
        result=(await observe('stop',previous=first['run']))['observation']
        self.assertEqual(result['workflows']['owa']['success'],1)
        self.assertEqual(result['workflows']['owa']['denied'],1)
        self.assertFalse(result['native_verified'])
        self.assertNotIn('PRIVATE',json.dumps(result))
        await self.send(request)
        self.assertEqual(result,(await observe('read'))['observation'])
        args['previous']=first['run']
        next_run=(await observe('start',**args))['observation']
        self.assertNotEqual(first['run'],next_run['run'])
        self.assertIn('error',await observe('stop',previous=first['run']))
        await service.stop()
        self.assertEqual((await observe('read'))['observation']['state'],'listener stopped')

    async def test_application_checks_distinguish_components_and_authentication(self):
        await self.enable()
        args=dict(name='portal',expected=self.routes.items['portal'].version,product='exchange',
                  build='15.2.1',client='16.0')
        report=await self.request('application-check',**args)
        self.assertEqual([c['http'] for c in report['checks']],[200,200,200])
        self.assertIn('Autodiscover settings',report['unverified'])
        self.assertEqual(len(self.received),3)
        self.assertFalse(self.routes.activity.events)
        self.assertIn('error',await self.request('application-check',**dict(args,client='invalid')))

    async def test_frontend_rotation_and_custom_rule(self):
        from pr0tect.gateway_settings import Settings
        prefs = self.routes.settings = Settings(self.routes.folder)
        await self.enable()
        item = self.routes.items['portal']
        server = item.server
        new = dict(host='app.example')
        live.generate(new)
        original = item.status()
        fields = dict(name='portal',expected=item.version,fingerprint=original['fingerprint'],cert=new['cert'])
        self.assertIn('error',await self.request('replace-certificate',**fields,key=item.c['key']))
        self.assertEqual(item.status(),original)
        self.assertNotIn('error',await self.request('replace-certificate',**fields,key=new['key']))
        self.assertIs(server,item.server)
        self.assertIn('error',await self.request('replace-certificate',**fields,key=new['key']))
        self.trust = ssl.create_default_context(cadata=new['cert'])
        req = b'GET /private?view=1 HTTP/1.1\r\nHost: app.example\r\n\r\n'
        result = await prefs.change('create',dict(name='Restricted',service='portal',method='GET',
                                    path='/private',revision=0),self.routes)
        self.assertIn(b'200',await self.send(req))
        change = dict(id=result['rules'][0]['id'],revision=1)
        await prefs.change('toggle',change,self.routes)
        self.assertIn(b'403',await self.send(req))
        self.assertEqual(len(self.received),1)
        self.assertEqual(prefs.stats()['hits'],1)
        self.assertEqual(Settings(self.routes.folder).stats()['enabled'],1)
        await prefs.change('toggle',dict(change,revision=2),self.routes)
        self.assertIn(b'200',await self.send(req))

    @unittest.skipUnless(Path('/var/lib/dpkg/info/modsecurity-crs.list').exists(),'Needs distribution CRS')
    async def test_outbound_policy(self):
        from pr0tect.rulesets import Rulesets, DEFAULT
        from pr0tect.gateway_settings import Settings
        fw = Rulesets(self.routes.folder)
        self.addAsyncCleanup(fw.close)
        await fw.start()
        self.routes.firewall = fw
        self.routes.settings = Settings(self.routes.folder)
        await self.enable()
        request = (b'GET / HTTP/1.1\r\nHost: app.example\r\nUser-Agent: client\r\n'
                   b'Accept: */*\r\nAccept-Encoding: gzip\r\n\r\n')
        listing = b'<title>Index of /</title><h1>Index of /</h1>'
        async def check(body,deny,encoding=b''):
            self.origin_reply = (b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n'+encoding+
                                 b'Content-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
            before = len(self.received)
            reply = await self.send(request)
            self.assertEqual(len(self.received),before+1)
            self.assertIn(b'403' if deny else b'200',reply.split(b'\r\n')[0])
            self.assertEqual(body in reply,not deny)
            self.assertNotIn(body.decode(),json.dumps(list(self.routes.activity.events)))
            return self.routes.activity.events[0]
        event = await check(listing,False)
        self.assertNotIn('response',event)
        for mode,threshold in [('block',4),('monitor',4),('block',5)]:
            policy = dict(DEFAULT,mode=mode,outbound=threshold)
            preview = await fw.request('policy',dict(service='portal',policy=policy),'tester',self.routes)
            await fw.request('approve',dict(ticket=preview['ticket']),'tester',self.routes)
            self.assertEqual(fw.pools['portal'].health()['loaded'],len(fw.manifest['files']))
            event = await check(listing,mode=='block' and threshold<=4)
            self.assertIn('950130',event['response_ids'])
            self.assertEqual(event['origin_status'],200)
            self.assertIn(b'accept-encoding: identity',self.received[-1].lower())
            clean = await check(b'Ordinary content',False)
            self.assertEqual(clean['response_ids'],[])
            encoded = await check(b'opaque reply',mode=='block',b'Content-Encoding: gzip\r\n')
            self.assertEqual(encoded['response'],'encoded')
            before = len(self.received)
            if mode=='block':
                self.assertIn(b'403',await self.send(request.replace(b'GET / ',b'GET /?q=%3Cscript%3Ealert(1)%3C/script%3E ')))
                self.assertEqual(len(self.received),before)
        self.assertEqual(sum(x['gaps'] for x in self.routes.activity.web_hours.values()),3)
