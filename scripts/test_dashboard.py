"""Check the real loopback dashboard with an independent HTTP client."""
import asyncio
import http.client
import json
import re
import tempfile
import unittest
from pathlib import Path

from lab_support import Account
from pr0tect.dashboard import CASES, Dashboard, document
from pr0tect.lab import rehearsal


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name) / 'atlas'
        session = Account(state).open()
        inventory = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        lab = rehearsal(state, inventory)
        gateway = await lab.__aenter__()
        self.addAsyncCleanup(lab.__aexit__, None, None, None)
        self.app = Dashboard(gateway)
        await self.app.start(0)
        self.addAsyncCleanup(self.app.close)
        self.auth = {'Origin': self.app.url, 'X-Pr0tect-Session': self.app.token}

    async def call(self, path, method='GET', headers=None):
        def request():
            client = http.client.HTTPConnection('127.0.0.1', self.app.port, timeout=10)
            try:
                client.request(method, path, headers=headers or {})
                with client.getresponse() as reply:
                    return reply.status, reply.headers, reply.read()
            finally:
                client.close()
        return await asyncio.to_thread(request)

    async def test_dashboard_actions_and_no_private_material(self):
        await self.app.run(list(CASES))
        status, headers, body = await self.call('/')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        self.assertNotIn(b'@@', body)
        self.assertNotIn(b'PRIVATE KEY', body)
        token = json.loads(re.search(rb'type="application/json">(.*?)</script>', body)[1])['token']
        self.assertEqual(token, self.app.token)
        for name, case in CASES.items():
            status, _, out = await self.call('/api/run/' + name, 'POST', self.auth)
            self.assertEqual(status, 200)
            row = json.loads(out)['runs'][-1]['items'][0]
            self.assertEqual((row['status'], row['matches']), case[-2:])
        status, _, out = await self.call('/api/run/mixed', 'POST', self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(out)['runs'][-1]['items']), 8)
        self.assertNotIn(self.app.token.encode(), out)
        self.assertEqual((await self.call('/api/state'))[2], out)

    async def test_reject_other_origins_custom_targets_and_repeated_actions(self):
        path = '/api/run/mixed'
        for bad in ({}, dict(self.auth, Origin='https://wrong.example'),
                    {**self.auth, 'X-Pr0tect-Session': 'invalid'}):
            self.assertEqual((await self.call(path, 'POST', bad))[0], 403)
        self.assertEqual((await self.call('/', headers={'Host': 'wrong.example'}))[0], 421)
        self.assertEqual((await self.call('/api/run/custom', 'POST', self.auth))[0], 404)
        self.assertEqual((await self.call(path))[0], 404)
        async with self.app.running:
            self.assertEqual((await self.call(path, 'POST', self.auth))[0], 409)
        self.assertFalse(self.app.runs)

    async def test_export_is_disconnected_and_history_bounded(self):
        for _ in range(25):
            await self.app.run(['preview'])
        self.assertEqual(len(self.app.runs), 24)
        report = document(self.app.snapshot())
        self.assertNotIn(self.app.token.encode(), report)
        self.assertIn(b"connect-src 'none'", report)
        self.assertNotRegex(report, rb'<(?:script|img|link)\s+[^>]*(?:src|href)="https?://')
        self.assertNotIn(b'PRIVATE KEY', report)
