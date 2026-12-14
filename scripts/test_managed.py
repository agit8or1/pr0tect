import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, AsyncMock, Mock

from pr0tect import managed
from pr0tect.transport import Refused


class ManagedTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        home = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(managed,'configure'))
        self.enterContext(patch.object(managed,'installed',return_value=None))
        self.app = managed.GatewayAdmin(home,home/'listeners')
        self.app.url = 'https://localhost:8787'

    async def call(self, path, method=b'GET', headers=(), body=b''):
        head = SimpleNamespace(method=method,target=path,headers=headers)
        return (await self.app.route(SimpleNamespace(head=head,body=body)))[1]

    async def test_no_sample_data_or_demo_endpoints(self):
        html = await self.call(b'/')
        for word in (b'Atlas',b'LAB-2099',b'Run test',b'@@DATA@@',b'@@NONCE@@'):
            self.assertNotIn(word,html)
        for element in (b'Protected services', b'id="sidebar"', b'Dashboard', b'Gateway health',
                        b'WAF & policies', b'VM sizing', b'Install & restart'):
            self.assertIn(element,html)
        self.assertIn(b'Firewall &amp; setup',html)
        snapshot = json.loads(await self.call(b'/api/state'))
        self.assertEqual(snapshot['protection']['services'],[])
        self.assertNotIn('token',snapshot)
        with self.assertRaises(Refused):
            await self.call(b'/response')

    async def test_click_uses_existing_admin_session_and_queues_one_restart(self):
        headers = [(b'origin',self.app.url.encode()),(b'x-pr0tect-session',self.app.token.encode()),
                   (b'content-type',b'application/json')]
        head=SimpleNamespace(method=b'POST',target=b'/api/software/install',headers=headers)
        message=SimpleNamespace(head=head,body=b'{"ticket":"review"}',session_key=b'admin',operator='admin')
        self.app.authorization=SimpleNamespace(sessions={b'admin':True})
        self.app.restart=Mock()
        async def submit(action,ticket,*,session,verify):
            self.assertEqual((action,ticket,session),('install',b'review',b'admin'))
            self.assertTrue(await verify())
            return dict(state='restart',revision='a'*40)
        self.app.software=SimpleNamespace(request=AsyncMock(side_effect=submit))
        with patch.object(managed.asyncio.get_running_loop(),'call_later') as schedule:
            result=json.loads((await self.app.route(message))[1])
            self.assertTrue(result['automatic'])
            history = self.app.history.read()
            self.assertEqual(history['changes'][0]['outcome'],'selected')
            self.assertNotIn('review',json.dumps(history))
            schedule.assert_called_once_with(1,self.app.restart)
            message.body=b'{}'
            with self.assertRaises(Refused):
                await self.app.route(message)
            self.app.software.request.assert_awaited_once()

    async def test_separate_authenticated_actions(self):
        headers = [(b'origin', self.app.url.encode()),(b'x-pr0tect-session',self.app.token.encode()),
                   (b'content-type',b'application/json')]
        for missing in range(len(headers)):
            with self.assertRaises(Refused):
                await self.call(b'/api/live/status',b'POST',headers[:missing]+headers[missing+1:],b'{}')
        with self.assertRaises(Refused) as caught:
            await self.call(b'/api/service/status',b'POST',headers,b'{}')
        self.assertEqual(caught.exception.status,404)
        report = await self.call(b'/api/live/status',b'POST',headers,b'{}')
        self.assertEqual(json.loads(report)['services'],[])


class StartupTests(unittest.TestCase):
    def test_service_mode_does_not_initialize_lab(self):
        from pr0tect import dashboard
        with patch.dict('os.environ',PR0TECT_SYSTEMD='1'), patch.object(dashboard,'initialize') as lab, \
                patch.object(managed,'run',return_value={'gateway':'stopped'}) as run:
            self.assertEqual(dashboard.dashboard(SimpleNamespace(port=8787)),{'gateway':'stopped'})
            run.assert_awaited_once_with(8787)
            lab.assert_not_called()

class HistoryTests(unittest.TestCase):
    def test_private_bounded_restart_history_and_storage_failure(self):
        folder=Path(self.enterContext(TemporaryDirectory()))
        history=managed.AdminHistory(folder)
        from contextlib import closing
        with closing(history._open()) as db, db:
            db.executemany('INSERT INTO changes(stamp,actor,operation) VALUES(?,?,?)',
                           ((i,'admin','policy') for i in range(501)))
        history.record('admin','enable','site')
        restored=managed.AdminHistory(folder).read()['changes']
        self.assertEqual(len(restored),500)
        self.assertEqual(restored[0]['subject'],'site')
        self.assertEqual(history.path.stat().st_mode & 0o777,0o600)
        with patch.object(history,'_open',side_effect=OSError):
            history.record('admin','stop','site')
            self.assertTrue(history.read()['warning'])
