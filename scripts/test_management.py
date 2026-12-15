import base64
import hashlib
import re
import secrets
import asyncio
from contextlib import closing
from urllib.parse import urlencode
from unittest.mock import patch
from pr0tect import access, operators
import http.client
from pathlib import Path
import subprocess
import tempfile
import unittest

from pr0tect.management import configure, PRIVATE
from pr0tect.profile import Invalid
from pr0tect.response import LocalHTTP
from pr0tect.rd_gateway_lab import contexts


class PrivateControl(unittest.IsolatedAsyncioTestCase):
    def test_url_command_reads_only_private_address(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch('sys.argv', ['pr0tect-admin', 'url']))
        self.enterContext(patch('pr0tect.operators.Path', return_value=folder))
        output = self.enterContext(patch('builtins.print'))
        db = self.enterContext(patch('pr0tect.operators.connect'))
        with self.assertRaises(Invalid):
            operators.main()
        for bad in ('0.0.0.0', '127.0.0.1', '192.0.2.1', '::1', 'invalid', 'invalid\nextra'):
            (folder / 'address').write_text(bad)
            with self.assertRaises(Invalid):
                operators.main()
        output.assert_not_called()
        for network in PRIVATE:
            address = str(network.network_address + 42)
            (folder / 'address').write_text(address + '\n')
            operators.main()
            output.assert_called_once_with(f'https://{address}:8787/')
            output.reset_mock()
        db.assert_not_called()

    async def test_authentication_and_origin(self):
        class App(LocalHTTP):
            async def route(self, _message):
                return 'text/plain', b'ok'

        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = App()
        app.token = 'fixture'
        self.enterContext(patch('pr0tect.management.Path.home', return_value=folder))
        address = str(PRIVATE[0].network_address + 42)
        (folder / 'address').write_text('0.0.0.0')
        with self.assertRaises(Invalid):
            configure(app, folder)
        (folder / 'address').write_text(address)
        password = 'a'*48
        with self.assertRaises(OSError):
            configure(app, folder)
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                        '-nodes','-subj','/CN=localhost','-keyout','dashboard.key','-out','dashboard.crt'],
                       cwd=folder, check=True, stderr=subprocess.DEVNULL)
        configure(app, folder)
        self.assertEqual(app.address, address)
        app.address = '127.0.0.1'
        app.tls_context, trust = contexts()
        url = await app.start(0)
        self.addAsyncCleanup(app.close)
        self.assertTrue(url.startswith('https://'))
        app.authorization.db = folder / 'operators.sqlite'
        def call(path, headers=None, body=None):
            import socket
            with socket.create_connection((app.address, app.port), timeout=5) as raw:
                with trust.wrap_socket(raw, server_hostname='localhost') as sock:
                    conn = http.client.HTTPConnection(app.address, app.port)
                    conn.sock = sock
                    conn.request('POST' if body is not None else 'GET', path, body=body, headers=headers or {})
                    reply = conn.getresponse()
                    self.assertEqual(reply.getheader("Referrer-Policy"), "same-origin")
                    return reply.status, reply.getheader('Set-Cookie'), reply.read()
        self.assertEqual((await asyncio.to_thread(call, '/', {'Host':'wrong.invalid'}))[0],421)
        first = (await asyncio.to_thread(call, '/'))[2]
        self.assertIn(b'Set up pr0tect', first)
        self.assertNotIn(b'name="code"', first)
        headers = {'Content-Type':'application/x-www-form-urlencoded','Origin':url}
        self.assertIn(b'Set up pr0tect', (await asyncio.to_thread(call, '/setup'))[2])
        stale = await asyncio.to_thread(call, '/login', headers, 'name=old')
        self.assertIn(b'Set up pr0tect', stale[2])
        self.assertNotIn(b'name="code"', stale[2])
        claim = secrets.token_urlsafe(32)
        body = urlencode(dict(claim=claim))
        with closing(operators.connect(app.authorization.db)) as db, db:
            db.execute('INSERT INTO setup VALUES (?,0)', (hashlib.sha256(claim.encode()).digest(),))
        async def start(data):
            return (await asyncio.to_thread(call, '/setup/start', headers, data))[2]
        self.assertNotIn(b'<code>',await start(body))
        with closing(operators.connect(app.authorization.db)) as db, db:
            db.execute('UPDATE setup SET expires=9999999999')
        self.assertNotIn(b'<code>',await start('claim=wrong'))
        self.assertEqual((await asyncio.to_thread(call, '/setup/start', {}, body))[0],403)
        form = await start(body)
        self.assertIn(b'data:image/svg+xml;base64,',form)
        seed = base64.b32decode(re.search(b'<code>(.*?)</code>',form)[1])
        ticket = re.search(b'name="ticket" value="(.*?)"',form)[1].decode()
        async def finish(code, confirm=password, name='admin'):
            fields = dict(name=name,password=password,confirm=confirm,ticket=ticket,code=code)
            return await asyncio.to_thread(call, '/setup/finish', headers, urlencode(fields))
        with patch('pr0tect.access._now',return_value=30):
            code = access.totp(seed,1)
            mismatch = (await finish(code,'wrong'))[2]
            self.assertIn(b'Passwords do not match', mismatch)
            self.assertIn(b'name="name" value="admin"', mismatch)
            self.assertNotIn(password.encode(), mismatch)
            invalid = (await finish(code, name='bad"><tag>'))[2]
            self.assertNotIn(b'<tag>', invalid)
            self.assertIn(b'bad&quot;&gt;&lt;tag&gt;', invalid)
            self.assertIn(base64.b32encode(seed),(await finish('invalid'))[2])
            status,cookie,_ = await finish(code)
            self.assertEqual(status,303)
            self.assertIn(b'Setup complete', (await asyncio.to_thread(call, '/setup'))[2])
            auth = dict(headers,Cookie=cookie.split(';')[0])
            self.assertEqual((await asyncio.to_thread(call, '/api/state',auth))[2],b'ok')
            self.assertEqual((await finish(code))[0],403)
            self.assertEqual((await asyncio.to_thread(call, '/setup/start',headers,body))[0],403)
            self.assertEqual((await asyncio.to_thread(call, '/logout',auth,b''))[0],303)
        self.assertIn(b'Administrator sign in', (await asyncio.to_thread(call, '/'))[2])
        self.assertEqual((await asyncio.to_thread(call, '/api/state'))[0],401)
        headers = {'Content-Type':'application/x-www-form-urlencoded','Origin':url}
        def login(step):
            return urlencode(dict(name='admin', password=password, code=access.totp(seed,step)))
        with patch('pr0tect.access._now',return_value=60):
            self.assertEqual((await asyncio.to_thread(call, '/login', {}, login(2)))[0],403)
            status,cookie,_ = await asyncio.to_thread(call, '/login', headers, login(2))
            self.assertEqual(status,303)
            self.assertIn('Secure; HttpOnly; SameSite=Strict', cookie)
            self.assertIsNone((await asyncio.to_thread(call, '/login', headers, login(2)))[1])
            auth = dict(headers, Cookie=cookie.split(';')[0])
            self.assertEqual((await asyncio.to_thread(call, '/api/state', auth))[2], b'ok')
            security = dict(auth, **{'Content-Type':'application/json','X-Pr0tect-Session':'fixture'})
            self.assertEqual((await asyncio.to_thread(call, '/api/security/status',auth,b'{}'))[0],403)
            self.assertEqual((await asyncio.to_thread(call, '/api/security/status',security,b'{}'))[0],200)
            sessions = app.authorization.sessions
            key, (user,peer,start,last) = next(iter(sessions.items()))
            aged = (user,peer,start-1800,last-1800)
            sessions[key] = aged
            self.assertEqual((await asyncio.to_thread(call, '/api/state',auth))[0],200)
            self.assertEqual(app.authorization.sessions[key],aged)
            activity = '/api/security/activity'
            self.assertEqual((await asyncio.to_thread(call,activity,auth,b'{}'))[0],403)
            self.assertEqual(app.authorization.sessions[key],aged)
            self.assertEqual((await asyncio.to_thread(call,activity,security,b'{}'))[0],200)
            renewed = app.authorization.sessions[key]
            self.assertEqual(renewed[:3],aged[:3])
            self.assertGreater(renewed[3],aged[3])
            self.assertEqual((await asyncio.to_thread(call, '/logout', auth, b''))[0],303)
            for age,idle in [(3601,3601),(28801,1)]:
                app.authorization.sessions[key] = (user,peer,start-age,last-idle)
                self.assertEqual((await asyncio.to_thread(call,activity,security,b'{}'))[0],401)
                self.assertNotIn(key,app.authorization.sessions)
            self.assertEqual((await asyncio.to_thread(call, '/api/state', auth))[0],401)
        with patch('pr0tect.access._now',return_value=90):
            _,cookie,_ = await asyncio.to_thread(call, '/login', headers, login(3))
            with closing(operators.connect(app.authorization.db)) as db, db:
                db.execute('UPDATE operators SET enabled=0')
            self.assertEqual((await asyncio.to_thread(call, '/api/state', dict(headers, Cookie=cookie.split(';')[0])))[0],401)
            self.assertIn(b'Administrator sign in',(await asyncio.to_thread(call, '/'))[2])
            self.assertEqual((await finish(code))[0],403)
