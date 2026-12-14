"""Native integration with the distribution's ModSecurity + OWASP CRS."""
import os
from pathlib import Path
import unittest

import h11
from pr0tect.transport import Message, Refused
from pr0tect.waf import Firewall

ROOT = Path(os.environ.get('PR0TECT_TEST_CRS','/'))


@unittest.skipUnless((ROOT/'etc/modsecurity/crs/crs-setup.conf').is_file(),'Install modsecurity-crs and libmodsecurity3')
class NativeWAF(unittest.IsolatedAsyncioTestCase):
    async def test_native_rules_and_worker_failure(self):
        engine = Firewall(ROOT)
        self.addAsyncCleanup(engine.close)
        await engine.start()
        async def inspect(target,body=b''):
            headers = [('Host','site.example'),('User-Agent','client'),('Accept','*/*')]
            if body:
                headers.extend([('Content-Type','application/json'),('Content-Length',str(len(body)))])
            req = Message(h11.Request(method='POST' if body else 'GET',target=target,headers=headers),body)
            return await engine.blocked(req,'127.0.0.1','127.0.0.2',8443)
        self.assertFalse(await inspect('/'))
        self.assertFalse(await inspect('/update',b'{"name":"ordinary text"}'))
        self.assertTrue(await inspect('/update',b'{'))
        self.assertTrue(await inspect('/?q=%3Cscript%3Ealert(1)%3C/script%3E'))
        self.assertTrue(await inspect('/update',b'{"test":"<script>alert(1)</script>"}'))
        for worker in list(engine.workers):
            worker.kill()
            await worker.wait()
        for _ in range(2):
            with self.assertRaises(Refused):
                await inspect('/')
        self.assertFalse(await inspect('/'))
