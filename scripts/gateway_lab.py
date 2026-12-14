"""Isolated web acceptance using fresh workspaces, TLS clients and a synthetic origin."""
import asyncio
from datetime import timedelta
import gzip
import hashlib
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

from h2.connection import H2Connection
from h2.events import ResponseReceived

from capacity_lab import Client
from lab_support import Account, save
from pr0tect import baseline
from pr0tect.certificates import LabTLS
from pr0tect.lab import HOST, ORIGIN, ROOT, echo, profile, request
from pr0tect.monitor import RULE_DIGEST, ruleset
from pr0tect.pool import Pool
from pr0tect.profile import Invalid
from pr0tect.sources import reputation_update
from pr0tect.store import stamp, utcnow
from pr0tect.transport import MAX_REQUEST


class GatewayAcceptance(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)/'gateway'
        session = Account(self.state).open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__,None,None,None)
        save(self.inv, profile(ORIGIN,8443))
        tls = LabTLS(self.state,self.inv,'origin')
        tls.refresh()
        self.ca = tls.public_root
        self.origin_calls = 0

        async def observed(reader, writer):
            self.origin_calls += 1
            await echo(reader, writer)

        server = await asyncio.start_server(observed,'127.0.0.1',0,ssl=tls.context)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        save(self.inv,profile(HOST,server.sockets[0].getsockname()[1]))
        self.inv.save_policy((ROOT/'examples/portal-policy.json').read_bytes(),0,'Application snapshot')

    async def start(self, *, trust=None, **options):
        self.pool = Pool(self.state,self.inv,'portal',trust or self.ca,2,event_wal=True,**options)
        self.addAsyncCleanup(self.pool.close)
        result = await self.pool.start()
        self.assertEqual(result['mode'],'monitor')
        self.assertEqual(result['ready'],2)

    async def committed(self, count):
        for _ in range(250):
            if sum(s.committed for s in self.pool.slots) == count:
                break
            await asyncio.sleep(.02)
        else:
            self.fail('Audit records did not settle')
        self.assertEqual(self.pool.write_errors,0)
        return next(e['metadata'] for e in self.inv.events('portal')['events'] if e['kind']=='request')

    async def released(self):
        for _ in range(250):
            if not any(slot.active for slot in self.pool.slots):
                return
            await asyncio.sleep(.02)
        self.fail('Connection credit did not return')

    async def call(self, method='GET', path='/preview', body=None, headers=None, status=200):
        count = sum(s.committed for s in self.pool.slots)
        code, _, payload = await asyncio.to_thread(request,self.pool.port,self.ca,method,path,body,headers)
        self.assertEqual(code,status)
        if code == 200:
            self.assertEqual(payload,body or b'lab response')
        event = await self.committed(count+1)
        self.assertEqual(event['status'],code)
        self.assertEqual(event['mode'],'monitor')
        return event

    async def tls(self, proto='http/1.1'):
        ctx = ssl.create_default_context(cafile=self.ca)
        ctx.set_alpn_protocols([proto])
        reader, writer = await asyncio.open_connection('127.0.0.1',self.pool.port,ssl=ctx,server_hostname=HOST)
        self.addCleanup(writer.close)
        self.assertEqual(writer.get_extra_info('ssl_object').selected_alpn_protocol(),proto)
        return reader, writer

    async def test_routing_protocol_and_limits(self):
        await self.start(connections=1)
        clean = await self.call()
        self.assertFalse(clean['matches'])
        self.assertEqual((await self.call(headers={'Host':'other.example'},status=421))['gaps'],['unknown_host'])
        self.assertEqual(self.origin_calls,1)
        reader, writer = await self.tls('h2')
        h2 = H2Connection()
        h2.initiate_connection()
        h2.send_headers(1,[(b':method',b'GET'),(b':scheme',b'https'),(b':authority',HOST.encode()),
                           (b':path',b'/preview'),(b'content-length',b'0'),(b'content-length',b'0')],
                        end_stream=True)
        writer.write(h2.data_to_send())
        await writer.drain()
        statuses = []
        while not statuses:
            chunk = await asyncio.wait_for(reader.read(16384),5)
            self.assertTrue(chunk)
            statuses.extend(dict(e.headers)[b':status'] for e in h2.receive_data(chunk)
                            if isinstance(e,ResponseReceived))
        self.assertEqual(statuses,[b'400'])
        self.assertEqual((await self.committed(3))['protocol'],'h2')
        for n, (header, expected) in enumerate([
                ('Content-Length: 0\r\nContent-Length: 0',400),
                ('Connection: upgrade\r\nUpgrade: other',400),
                (f'Content-Length: {MAX_REQUEST+1}',413)],4):
            reader, writer = await self.tls()
            writer.write(f'POST /publish HTTP/1.1\r\nHost: {HOST}\r\n{header}\r\n\r\n'.encode())
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(),5)
            self.assertEqual(int(line.split()[1]),expected)
            self.assertEqual((await self.committed(n))['inspection'],'skipped')
        self.assertEqual(self.origin_calls,1)
        compressed = gzip.compress(b'x'*65537)
        sample = await self.call('POST','/publish',compressed,{'Content-Type':'application/json',
                                                            'Content-Encoding':'gzip'})
        self.assertEqual(sample['inspection'],'skipped')
        self.assertEqual(sample['gaps'],['expansion_limit'])
        self.assertEqual(sample['matches'],['WEB-002'])
        await self.released()
        stalled = [await self.tls(),await self.tls()]
        with self.assertRaises(OSError):
            await self.tls()
        self.assertEqual(self.pool.rejected,1)
        for reader, writer in stalled:
            line = await asyncio.wait_for(reader.readline(),15)
            self.assertEqual(int(line.split()[1]),504)
        self.assertEqual((await self.committed(9))['gaps'],['request_timeout'])
        await self.released()
        self.assertEqual((await self.call())['status'],200)
        self.assertEqual(self.origin_calls,3)
        print('TRANSPORT unknown host, both protocols, size cap, expansion, saturation, deadlines and recovery passed')

    async def test_origin_identity(self):
        # The client trusts the listener. The supervisor and workers receive a
        # different disposable CA for their origin trust store.
        with Account(self.state.parent/'other').open() as other:
            save(other,profile(ORIGIN,8443))
            ca = LabTLS(self.state.parent/'other',other,'origin')
            ca.refresh()
            await self.start(trust=ca.public_root)
        # The synthetic origin sees the client reject the untrusted chain.
        loop = asyncio.get_running_loop()
        def origin_reset(loop, context):
            if not isinstance(context.get('exception'), ConnectionResetError):
                loop.default_exception_handler(context)
        self.addCleanup(loop.set_exception_handler, loop.get_exception_handler())
        loop.set_exception_handler(origin_reset)
        await self.call(status=502)
        self.assertEqual(self.origin_calls,0)
        self.assertIn('upstream_identity_mismatch',[e['kind'] for e in self.inv.events('portal')['events']])
        print('TRUST unrelated issuer refused, zero requests delivered to the origin')

    async def test_rules_sources_and_budgets(self):
        self.assertEqual(hashlib.sha256((ROOT/'pr0tect/web-rules-v2.json').read_bytes()).hexdigest(),RULE_DIGEST)
        policy = json.loads((ROOT/'examples/source-policy.json').read_bytes())
        policy['rate'] = dict(per_minute=1,burst=5)
        policy['routes'][0]['rate'] = dict(per_minute=1,burst=2)
        self.inv.save_policy(json.dumps(policy).encode(),1,'Untrusted forwarding peer')
        await self.start()
        event = await self.call(headers={'X-Forwarded-For':'192.0.2.51'})
        self.assertEqual((event['source'],event['gaps']),('peer',['unknown_country']))
        await self.pool.close()
        policy['sources']['trusted_proxies'] = ['127.0.0.1/32']
        self.inv.save_policy(json.dumps(policy).encode(),2,'Dedicated synthetic peer')
        args = (self.inv,'portal',b'198.51.100.0/24\n2001:db8:2::/48\n','offline','Synthetic fixture',
                stamp(utcnow()+timedelta(hours=1)))
        approval = reputation_update(*args)
        reputation_update(*args,approve=approval['approve_sha256'],reason='Reviewed synthetic source networks')
        await self.start()
        shared = {'X-Forwarded-For':'192.0.2.51','Content-Type':'application/json'}
        events = []
        for _ in range(3):
            events.append(await self.call('POST','/publish',b'{}',shared))
        self.assertEqual([e['matches'] for e in events],[[],[],['RATE-002']])
        self.assertEqual({e['worker'] for e in events},{1,2})
        for ip in ('192.0.2.52','2001:db8:1::5'):
            event = await self.call(headers={'X-Forwarded-For':ip})
            self.assertEqual((event['matches'],event['source']),([], 'forwarded'))
        for ip in ('198.51.100.4','2001:db8:2::5'):
            event = await self.call(headers={'X-Forwarded-For':ip})
            self.assertEqual(event['matches'],['SRC-001','SRC-002','SRC-003','RATE-001'])
            self.assertEqual(len(event['reputation_sha256']),64)
        for method,path,body,media,expected in (
            ('POST','/preview',b'x','text/plain',['WEB-001','WEB-002']),
            ('GET','/publish',None,'application/json',['WEB-001']),
            ('POST','/publish',b'x'*8193,'application/json',['WEB-002']),
            ('POST','/publish',b'{}','text/plain',['WEB-003']),
            ('GET','/preview',None,'text/plain',[])):
            event = await self.call(method,path,body,dict(shared,**{'Content-Type':media}))
            self.assertEqual([r for r in event['matches'] if r.startswith('WEB-')],expected)
            self.assertEqual((event['ruleset'],event['route'],event['policy_revision']),
                             (ruleset()['version'],path,4))
            self.assertEqual(event['gaps'],[])
        history = self.inv.events('portal')
        self.assertEqual(history['service'],'portal')
        self.assertNotIn('192.0.2.51',json.dumps(history))
        self.assertNotIn('2001:db8:',json.dumps(history))
        print('RULES web-lab-2, two routes, IPv4 and IPv6, reputation, country and shared budgets passed')

    async def test_reviewed_baseline(self):
        await self.start(session_requests=64)
        clients = []
        for proto in ('h2','http/1.1'):
            ctx = ssl.create_default_context(cafile=self.ca)
            ctx.set_alpn_protocols([proto])
            c = await Client.connect(self.pool.port,ctx,proto)
            self.addCleanup(c.writer.close)
            clients.append(c)
        start = utcnow().replace(second=0,microsecond=0)-timedelta(minutes=8)
        total = 0

        async def window(index, count, kind):
            nonlocal total
            at = start+timedelta(minutes=2*index)
            # Keep three consecutive windows distinct without waiting six
            # minutes. Only the request journal timestamp is controlled.
            with patch('pr0tect.journal.utcnow',return_value=at):
                for _ in range(count//2):
                    await asyncio.gather(*(c.request(kind) for c in clients))
                total += count
                await self.committed(total)
            params = (self.inv,'portal',stamp(at),stamp(at+timedelta(minutes=2)))
            result = baseline.preview(*params)
            self.assertEqual(result['sample']['count'],count)
            self.assertEqual(result['sample']['distributions']['requests_per_minute'],{str(count):1,'0':1})
            return params, result

        params, low = await window(0,4,'read')
        self.assertTrue(low['sample']['insufficient'])
        with self.assertRaises(Invalid):
            baseline.approve(*params,0,low['sha256'],'Too few observations')
        params, initial = await window(1,24,'read')
        baseline.approve(*params,0,initial['sha256'],'Reviewed reads')
        params, changed = await window(2,30,'json')
        self.assertCountEqual(changed['changes'],['route','method','size','requests_per_minute'])
        self.assertEqual(baseline.current(self.inv,'portal')['revision'],1)
        with self.assertRaises(Invalid):
            baseline.approve(*params,1,initial['sha256'],'Wrong digest')
        baseline.approve(*params,1,changed['sha256'],'Reviewed new publish workload')
        self.assertEqual(baseline.current(self.inv,'portal')['revision'],2)
        self.assertEqual(self.origin_calls,58)
        print('BASELINE 58 verified exchanges, low sample refused, four changes reviewed, new revision approved')


if __name__ == '__main__':
    unittest.main()
