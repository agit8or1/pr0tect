import asyncio
import unittest
from unittest.mock import patch
from pr0tect import dns_lab as dns


class DNSLab(unittest.IsolatedAsyncioTestCase):
    async def test_demo(self):
        self.assertEqual(await dns.demo(),dict(passed=True,udp=7,tcp=6,refused=2,
            mismatched=2,edns_bytes=1052,retry_bytes=8124,answers=32))

    def test_scope(self):
        for name in ('*.test:A','foo.org:A','foo.test:NS','test:A','a..test:A',
                     'K.test:A','a.test','-a.test:A','a'*64+'.test:A',None):
            with self.assertRaises(dns.Invalid):
                dns.Monitor(12345,[name])
        for port in (53,65536,True,'5353'):
            with self.assertRaises(dns.Invalid):
                dns.Monitor(port,[])

    def test_format(self):
        raw = dns.question('portal.test','A')
        opt = dns.question('portal.test','A',size=4096)
        self.assertEqual(dns.parse(opt).size,1232)
        self.assertEqual(dns.parse(dns.question('portal.test','A',size=64)).size,512)
        for bad in (raw[:-1],raw+b'\0',raw[:12]+b'\xc0\x0c'+raw[-4:],raw[:-1]+b'\2',
                    raw[:2]+b'\x81'+raw[3:],raw[:5]+b'\2'+raw[6:],opt[:-1],
                    opt[:-5]+b'\1'+opt[-4:],opt+b'x',b'',b'x'*513):
            with self.assertRaises(dns.Invalid):
                dns.parse(bad)

    async def test_only_exact_exceptions_forward(self):
        raw = dns.question('portal.test','A')
        with patch.object(dns,'exchange') as send:
            for allow in ([],['portal.test:AAAA'],['sub.portal.test:A'],['other.test:A']):
                monitor = dns.Monitor(12345,allow)
                q = dns.parse(raw)
                for tcp in (True,False):
                    self.assertEqual(await monitor.forward(q,raw,tcp),q.reply(5))
            send.assert_not_called()
            monitor = dns.Monitor(12345,['Portal.test:A'])
            send.return_value = q.reply(0)
            self.assertEqual(await monitor.forward(q,raw,True),q.reply(0))
            send.assert_awaited_once_with(12345,raw,True)

    async def test_upstream_failure(self):
        monitor = dns.Monitor(12345,['portal.test:TXT'])
        raw = dns.question('portal.test','TXT')
        q = dns.parse(raw)
        wrong = dns.parse(dns.question('other.test','TXT'))
        with patch.object(dns,'exchange') as send:
            for bad in (raw,q.reply(0)+b'x',q.reply(0,[dns.answer(16,b'\x02X')]),
                        q.reply(0,[dns.answer(1,b'abcd')]),q.reply(0x200),wrong.reply(0),
                        q.reply(0,[dns.answer(16,b'\x01X')])[:-1],b'x'*(dns.MAX_REPLY+1)):
                send.return_value = bad
                self.assertEqual(await monitor.forward(q,raw,True),q.reply(2))
            send.side_effect = TimeoutError()
            self.assertEqual(await monitor.forward(q,raw,False),q.reply(2))

    async def test_same_id_and_fragmented_tcp(self):
        upstream = dns.Listener(dns.fixture)
        await upstream.start()
        self.addAsyncCleanup(upstream.close)
        monitor = dns.Monitor(upstream.port,['portal.test:A','missing.test:A'])
        with self.assertRaises(dns.Invalid):
            await monitor.start(upstream.port)
        await monitor.start()
        self.addAsyncCleanup(monitor.close)
        async def check(name,tcp):
            data = dns.question(name,'A')
            expected = await dns.fixture(dns.parse(data),data,tcp)
            self.assertEqual(await asyncio.wait_for(dns.exchange(monitor.port,data,tcp),4),expected)
        await asyncio.gather(*(check(name,tcp) for name in ('portal.test','missing.test')
                               for tcp in (True,False)))
        reader,writer = await asyncio.open_connection(dns.LOCAL,monitor.port)
        try:
            data = dns.question('missing.test','A')
            writer.write(b'\0')
            await asyncio.sleep(.01)
            writer.write(bytes([len(data)])+data)
            self.assertEqual(await asyncio.wait_for(dns.read_frame(reader,512),4),dns.parse(data).reply(3))
            self.assertEqual(await asyncio.wait_for(reader.read(),2),b'')
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_drop_bad_frame(self):
        monitor = dns.Monitor(12345,[])
        await monitor.start()
        self.addAsyncCleanup(monitor.close)
        reader,writer = await asyncio.open_connection(dns.LOCAL,monitor.port)
        try:
            writer.write(dns.LENGTH.pack(513))
            self.assertEqual(await asyncio.wait_for(reader.read(),2),b'')
            self.assertEqual(monitor.stats,{'dropped':1})
        finally:
            writer.close()
            await writer.wait_closed()
