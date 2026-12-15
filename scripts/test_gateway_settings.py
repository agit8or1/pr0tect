from contextlib import closing
import json
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from pr0tect import access, operators
from pr0tect.gateway_settings import Settings, Invalid, post
from pr0tect.management import Sessions
from pr0tect.live import Routes


class Preferences(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = Settings(self.root)
        self.routes = Routes('127.0.0.1',self.root)

    def test_cve_metadata(self):
        folder = self.root/'usr/share/modsecurity-crs/rules'
        folder.mkdir(parents=True)
        (folder/'REQUEST-932-test.conf').write_text(
            "# CVE-2000-9999\n"
            "SecRule x y \"id:1,msg:'Example CVE-2001-12345',tag:'attack-rce'\"\n"
            "SecRule x y \"id:2,msg:'Example',tag:'attack-injection-php',ref:'cve-2001-12345'\"\n"
            "SecRule x CVE-2001-5555 \"id:3,msg:'Other',tag:'attack-sqli'\"\n")
        self.settings.load_catalog(self.root)
        stats = self.settings.stats()
        self.assertEqual((stats['cves'],stats['linked'],stats['injection'],stats['rce']),(1,2,1,1))
        self.assertEqual(self.settings.signatures['2']['cves'],['CVE-2001-12345'])

    def test_catalog(self):
        folder = self.root/'usr/share/modsecurity-crs/rules'
        folder.mkdir(parents=True)
        source = folder/'REQUEST-932-example.conf'
        rule = """SecRule x y "id:932100,msg:'Example',tag:'attack-rce',tag:'paranoia-level/1'"\n"""
        source.write_text(rule)
        self.settings.load_catalog(self.root)
        self.assertEqual(self.settings.stats()['new'],0)
        source.write_text(rule+rule.replace('932100','932101'))
        current = Settings(self.root)
        current.load_catalog(self.root)
        self.assertEqual(current.stats()['rce'],2)
        self.assertEqual(current.stats()['new'],1)
        with patch('time.time',return_value=9999999999):
            self.assertEqual(current.stats()['new'],0)

    async def test_private_integrations(self):
        s = self.settings
        api = dict(revision=0,enabled=True,model='test',secret='private-token',clear=False)
        status = await s.change('ai',api,self.routes)
        self.assertNotIn(api['secret'],json.dumps(status))
        self.assertEqual(s.path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(Invalid):
            await s.change('ai',api,self.routes)
        hook = dict(revision=1,enabled=True,threshold=2,cooldown=10,clear=False,secret='https://hooks.example/secret')
        status = await s.change('alerts',hook,self.routes)
        self.assertNotIn(hook['secret'],json.dumps(status))
        with patch('pr0tect.gateway_settings.post',return_value='Advice') as send:
            s.blocked()
            self.assertIsNone(s.task)
            s.blocked()
            await s.task
            s.blocked()
            send.assert_called_once_with(hook['secret'],dict(event='pr0tect.blocks',seconds=60,count=2))
            self.routes.activity.record(dict(name='internal',kind='https'),'a','192.0.2.1','blocked','WAF',403)
            result = await s.change('analyze',dict(revision=2),self.routes)
            self.assertEqual(result['message'],'Advice')
            self.assertNotIn('192.0.2.1',str(send.call_args))
            self.assertNotIn('internal',str(send.call_args))
        with self.assertRaises(Invalid):
            post('https://127.0.0.1/local',{})

    def test_invitation_mfa_and_revocation(self):
        sessions = Sessions(self.root/'operators.sqlite')
        seed = secrets.token_bytes(20)
        password = secrets.token_urlsafe(32)
        with closing(operators.connect(sessions.db)) as db, db:
            access.register(db,access.Login(operators.TENANT,'admin',password,access.totp(seed,access._now()//30)),seed)
        team = sessions.team
        def manage(action,name):
            return team.manage(sessions,'admin',action,dict(name=name))
        with self.assertRaises(Invalid):
            manage('disable','admin')
        claim = manage('invite','second')['link'].split('=')[1]
        def submit(action,**data):
            return team.submit(sessions.db,b'/invite/'+action,urlencode(data).encode(),'127.0.0.1')
        self.assertIn(b'<code>',submit(b'start',claim=claim)[1])
        self.assertNotIn(b'<code>',submit(b'start',claim=claim)[1])
        i = team.pending['second']
        data = dict(name='second',ticket=i['ticket'],password=password,confirm=password,
                    code=access.totp(i['seed'],access._now()//30))
        self.assertEqual(submit(b'finish',**data),'second')
        self.assertNotEqual(submit(b'finish',**data),'second')
        sessions.sessions['fake'] = ('second',)
        manage('disable','second')
        self.assertFalse(sessions.sessions)
        self.assertTrue(manage('enable','second')['users'][1]['enabled'])
