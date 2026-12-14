import asyncio
import json
import ssl
import unittest

from pr0tect import mail_lab as mail


class MailTests(unittest.IsolatedAsyncioTestCase):
    async def test_transport_and_redaction(self):
        result = await mail.demo()
        p = result['protocols']
        self.assertEqual(p['smtp']['sequence_refusals'],4)
        self.assertEqual(p['smtp']['mode'],'STARTTLS')
        self.assertEqual(result['visibility'],'connection metadata only')
        for name in ('imap','pop3'):
            self.assertEqual(p[name]['items'],1)
            self.assertEqual(p[name]['mode'],'implicit TLS')
            self.assertGreaterEqual(p[name]['sync_ms'],0)
            self.assertGreater(p[name]['login_ms'],0)
        for item in p.values():
            self.assertIn(item['tls'],('TLSv1.2','TLSv1.3'))
        for marker in ('fixture','lab.test','Subject','PASS ','LOGIN ','synthetic'):
            self.assertNotIn(marker,json.dumps(result))

    def test_queue(self):
        q = mail.Mailbox()
        for i in range(8):
            self.assertTrue(q.accept(10+i))
        self.assertFalse(q.accept(21))
        self.assertEqual(q.health(69),dict(depth=8,stalled=False,full=True))
        self.assertTrue(q.health(70)['stalled'])
        q.drain()
        self.assertEqual(q.health(200),dict(depth=0,stalled=False,full=False))

    async def test_untrusted_starttls(self):
        server,_ = mail.contexts()
        _,other = mail.contexts()
        queue = mail.Mailbox()
        with self.assertRaises(ssl.SSLCertVerificationError):
            await mail.exercise('smtp',server,other,queue)
        self.assertEqual(queue.depth,0)

    async def test_line_bound(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b'x'*999+b'\r\n')
        with self.assertRaises(mail.Invalid):
            await mail.line(reader)
