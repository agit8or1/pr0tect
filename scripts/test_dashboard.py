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

    async def test_monitor_preview_apply_and_restore_preserve_history(self):
        await self.app.run(['method', 'medium', 'large', 'media', 'host'])
        start = self.app.snapshot()
        self.assertEqual(len(start['options']), 8)
        self.assertEqual(start['mask'], 7)
        self.assertEqual(len(self.app.history), 1)
        for option in start['options']:
            decisions = option['cases']
            for bit, name in enumerate(['method', 'medium', 'media']):
                self.assertEqual(bool(decisions[name]['matches']), bool(option['mask'] & 1 << bit))
            self.assertEqual(decisions['large']['gaps'], ['inspection_budget'])
            self.assertEqual(decisions['preview']['matches'], [])
            self.assertNotIn('host', decisions)
        path = '/api/policy/1/1/0'
        review = {**self.auth, 'X-Pr0tect-Review': start['options'][0]['digest']}
        for bad, status in [({}, 403), (self.auth, 400), ({**review, 'X-Pr0tect-Review': 'wrong'}, 409)]:
            self.assertEqual((await self.call(path, 'POST', bad))[0], status)
        self.assertEqual((await self.call('/api/policy/1/2/0', 'POST', review))[0], 409)
        self.assertEqual((await self.call('/api/policy/1/1/8', 'POST', review))[0], 404)
        async with self.app.running:
            self.assertEqual((await self.call(path, 'POST', review))[0], 409)
        self.assertEqual((await self.call(path, 'POST', review))[0], 200)
        self.assertEqual((await self.call(path, 'POST', review))[0], 409)
        await self.app.run(['method', 'medium', 'large', 'media', 'host'])
        changed = self.app.snapshot()
        self.assertEqual(changed['runs'][0], start['runs'][0])
        self.assertEqual(changed['runs'][1]['items'][-1]['status'], 421)
        for row in changed['runs'][1]['items']:
            self.assertEqual(row['revision'], 2)
            self.assertEqual(row['matches'], [])
        self.assertEqual(changed['runs'][1]['items'][2]['inspection'], 'skipped')
        restore = {**review, 'X-Pr0tect-Review': start['options'][7]['digest']}
        self.assertEqual((await self.call('/api/policy/2/2/7', 'POST', restore))[0], 200)
        await self.app.run(['method', 'medium', 'large', 'media', 'host'])
        final = self.app.snapshot()
        self.assertEqual(final['revision'], 3)
        self.assertEqual([r['mask'] for r in final['history']], [7, 0, 7])
        self.assertEqual(final['routes'], start['routes'])
        self.assertEqual([r['matches'] for r in final['runs'][2]['items']],
                         [r['matches'] for r in start['runs'][0]['items']])
        self.assertEqual(self.app.gateway.inventory.show('portal', policy=True)['policy']['mode'], 'monitor')

    async def test_workflow_results_separate_from_traffic(self):
        await self.app.run(['publish'])
        status, _, body = await self.call('/api/workflows', 'POST', self.auth)
        result = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(result['workflows']['passed'], 6)
        self.assertEqual(result['workflows']['source'], 'synthetic origin')
        self.assertEqual(len(result['runs']), 1)
        self.assertNotIn(b'HttpOnly', body)
        self.assertNotIn(self.app.token.encode(), body)

    async def test_honeypot_controls_do_not_send_or_mix_with_app_traffic(self):
        self.assertFalse(self.app.snapshot()['decoy']['active'])
        async def post(action, expected=200):
            code, _, raw = await self.call('/api/decoy/' + action, 'POST', self.auth)
            self.assertEqual(code, expected)
            return json.loads(raw) if code == 200 else None
        self.assertEqual((await self.call('/api/decoy/start', 'POST'))[0], 403)
        await post('sample', 409)
        self.assertTrue((await post('start'))['active'])
        await post('start', 409)
        result = await post('sample')
        self.assertEqual(result['count'], 1)
        self.assertEqual(result['report']['methods'], {'GET': 1})
        self.assertFalse((await post('stop'))['active'])
        self.assertFalse(self.app.runs)
        self.assertEqual((await post('refresh'))['count'], 1)
        packet = await post('export')
        verified = self.app.decoy.evidence.verify(json.dumps(packet).encode())
        self.assertTrue(verified['verified'])
        for action in ('report', 'send', 'private', 'community'):
            await post(action, 404)
        self.assertNotIn('lab-example', json.dumps(packet))

    async def test_software_requires_installer_origin_and_session(self):
        from unittest.mock import AsyncMock
        url = '/api/software/check'
        self.assertEqual((await self.call(url, 'POST', self.auth))[0], 404)
        self.app.software = AsyncMock()
        self.app.software.request.return_value = dict(state='current')
        for headers in ({}, dict(self.auth, Origin='https://wrong.example')):
            self.assertEqual((await self.call(url, 'POST', headers))[0], 403)
        self.app.software.request.assert_not_awaited()
        self.assertEqual((await self.call(url, 'POST', self.auth))[0], 200)
        self.app.software.request.assert_awaited_once_with('check', b'')

    async def test_managed_update_restarts_only_after_verified_selection(self):
        from unittest.mock import AsyncMock, Mock
        from pr0tect.management import COOKIE, session_key
        self.app.authorization = Mock(guard=AsyncMock(return_value=None))
        self.app.restart_service = Mock()
        self.app.schedule_restart = Mock()
        self.app.software = Mock()
        self.app.software.lock.locked.return_value = False
        self.app.software.next_launch.return_value = {'state': 'running'}
        self.app.software.status.return_value = {'restart': False}
        self.app.software.request = AsyncMock(return_value={'state': 'review', 'ticket': 'a'*12})
        headers = dict(self.auth, Cookie=COOKIE+'=fixture')
        self.assertEqual((await self.call('/api/software/check', 'POST', self.auth))[0], 403)
        self.assertEqual((await self.call('/api/software/check', 'POST', headers))[0], 200)
        self.app.software.request.assert_awaited_once_with('check', b'', browser_session=session_key([(b'cookie', headers['Cookie'].encode())]))
        self.app.schedule_restart.assert_not_called()
        headers['X-Pr0tect-Code'] = 'a'*12
        self.app.software.request.return_value = {'state': 'error'}
        await self.call('/api/software/install', 'POST', headers)
        self.app.schedule_restart.assert_not_called()
        self.app.software.request.return_value = {'state': 'restart', 'revision': 'b'*40, 'software': {}}
        status, _, data = await self.call('/api/software/install', 'POST', headers)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['state'], 'restarting')
        self.app.schedule_restart.assert_called_once()
        self.app.schedule_restart.reset_mock()
        self.assertEqual((await self.call('/api/software/restart', 'POST', headers))[0], 409)
        self.app.software.next_launch.return_value = {'state': 'staged'}
        self.assertEqual((await self.call('/api/software/restart', 'POST', headers))[0], 200)
        self.app.schedule_restart.assert_called_once()

    async def test_restart_pending_is_read_only_and_does_not_repeat_selector(self):
        from unittest.mock import AsyncMock, Mock
        from pr0tect.management import COOKIE
        stopped = asyncio.Event()
        self.app.authorization = Mock(guard=AsyncMock(return_value=None))
        self.app.restart_service = Mock(side_effect=stopped.set)
        self.app.software = Mock()
        self.app.software.lock.locked.return_value = False
        self.app.software.next_launch.return_value = {'state': 'staged'}
        self.app.software.status.return_value = dict(
            current='a'*40, next_launch={'state':'staged','revision':'b'*40}, restart=True)
        self.app.software.request = AsyncMock()
        headers = dict(self.auth, Cookie=COOKIE+'=fixture')
        status, _, raw = await self.call('/api/software/restart', 'POST', headers)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)['software']['restart_pending'])
        for action in ('restart','check','install','rollback'):
            status, _, raw = await self.call('/api/software/'+action, 'POST', headers)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)['state'], 'restarting')
        status, _, raw = await self.call('/api/state', headers=headers)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)['software']['restart_pending'])
        self.app.software.request.assert_not_awaited()
        await asyncio.wait_for(stopped.wait(), 4)
        self.app.restart_service.assert_called_once()
