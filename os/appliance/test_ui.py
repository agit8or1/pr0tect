"""Real loopback HTTPS requests to the web handler; no appliance/network changes."""
import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import re
import secrets
import socket
import warnings
import ssl
import sys
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import urlencode

import ui


class Fixture:
    def __init__(self, directory, *, viewer=False, expired=False, dashboard=False):
        self.password='synthetic fixture '+secrets.token_hex(12)
        salt=secrets.token_bytes(16)
        self.verifier=None if viewer else salt+hashlib.pbkdf2_hmac('sha256',self.password.encode(),salt,600000)
        self.role='viewer' if viewer else 'admin'
        self.channel=Mock()
        self.channel.recv.side_effect=lambda n,*a: (2).to_bytes(4,'big') if n==4 else b'{}'
        self.token=secrets.token_hex(24)
        ctx=ui.management_tls_context(directory/'cert.pem',directory/'key.pem')
        self.handshake_reports=[]
        class Server(http.server.HTTPServer):
            def server_bind(server):
                ui.bind_management(server.socket,server.server_address)
                server.server_address=server.socket.getsockname()
                server.server_name,server.server_port=server.server_address
            def get_request(server):
                return ui.accept_management_tls(server.socket,ctx,self.handshake_reports.append)
        self.server=Server(('127.0.0.1',0),None)
        self.server.failures=0
        self.server.completed=False
        self.authority='127.0.0.1:'+str(self.server.server_port)
        self.url='https://'+self.authority
        self.deadline=time.monotonic()+(-1 if expired else 60)
        page='<h1>Private dashboard</h1><script nonce="'+self.token+'"></script>'
        if dashboard:
            path=Path(__file__).parent
            page=(path/'dashboard.html').read_text().replace('/* MIGRATION */',(path/'migration.js').read_text()).replace('NONCE_VALUE',self.token).replace('BUILD_VALUE','test').replace('SLOT_VALUE','A')
        self.page=page
        self.server.RequestHandlerClass=ui.make_handler(self.authority,page,self.token,self.channel,self.role,
                                                           self.password if viewer else None,self.deadline,self.verifier)
        self.client=ssl.create_default_context(cafile=str(directory/'cert.pem'))
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
    def request(self,method='GET',path='/',body=None,headers=None):
        with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',self.server.server_port,context=self.client,timeout=4)) as c:
            c.request(method,path,body,headers or {})
            result=c.getresponse()
            return result.status,dict(result.getheaders()),result.read().decode()
    def csrf(self):
        code,headers,body=self.request()
        assert code==200
        return re.search(r'name="csrf" value="([^"]+)"',body)[1]
    def login(self, token, password=None, headers=None, username=None):
        return self.request('POST','/login',urlencode(dict(username=username or self.role,
             password=self.password if password is None else password,csrf=token)),
             {'Origin':self.url,'Content-Type':'application/x-www-form-urlencoded',**(headers or {})})


@contextlib.contextmanager
def fixture(**kwargs):
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                       '-noenc','-days','1','-subj','/CN=synthetic-local','-addext','subjectAltName=IP:127.0.0.1',
                       '-keyout',str(p/'key.pem'),'-out',str(p/'cert.pem')],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        f=Fixture(p,**kwargs)
        try: yield f
        finally: f.close()


class ManagementTLS(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux socket MSS')
    def test_listener_mss_and_response_body(self):
        with fixture(dashboard=True) as f:
            with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',f.server.server_port,context=f.client,timeout=4)) as c:
                c.connect()
                self.assertLessEqual(c.sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG),ui.MANAGEMENT_TCP_MSS)
                c.request('GET','/')
                r=c.getresponse()
                body=r.read()
                self.assertEqual(len(body),int(r.getheader('Content-Length')))
                self.assertIn(b'Sign in to management',body)
            token=f.csrf()
            status,h,_=f.login(token)
            self.assertEqual(status,303)
            cookie=h['Set-Cookie'].split(';')[0]
            status,headers,body=f.request(headers={'Cookie':cookie})
            self.assertEqual(status,200)
            self.assertEqual(len(body.encode()),int(headers['Content-Length']))
            self.assertEqual(body,f.page)

    def test_diagnostics_are_nonempty_bounded_and_safe(self):
        self.assertEqual(ui.management_tls_reason(ssl.SSLError("synthetic sensitive detail")), 'TLS_ERROR')
        self.assertEqual(ui.management_tls_reason(TimeoutError()), 'HANDSHAKE_TIMEOUT')
        self.assertEqual(ui.management_tls_reason(ssl.SSLEOFError()), 'CLIENT_DISCONNECTED')
        self.assertIn('https://', ui.management_tls_hint('HTTP_REQUEST'))
        self.assertIn('fingerprint', ui.management_tls_hint('TLSV1_ALERT_UNKNOWN_CA'))
        for exc in (BrokenPipeError(), ConnectionResetError(), TimeoutError(), ssl.SSLEOFError()):
            self.assertTrue(ui.management_transport_disconnect(exc))
        self.assertFalse(ui.management_transport_disconnect(ValueError("unexpected")))
        self.assertFalse(ui.management_transport_disconnect(OSError("unexpected")))

    def test_aborted_tcp_probes_do_not_consume_login_attempts(self):
        with fixture() as f:
            for _ in range(10):
                with socket.create_connection(('127.0.0.1',f.server.server_port),timeout=4):
                    pass
            self.assertEqual(f.request()[0],200)
            self.assertEqual(f.server.failures,0)
            self.assertEqual(len(f.handshake_reports),10)
            self.assertTrue(all(isinstance(reason,str) and reason for reason in f.handshake_reports))


    def test_tls12_and_tls13_login_page(self):
        with fixture() as f:
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                with self.subTest(version=version):
                    f.client.minimum_version=version
                    f.client.maximum_version=version
                    with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',f.server.server_port,context=f.client,timeout=4)) as conn:
                        conn.connect()
                        self.assertEqual(conn.sock.version(),{ssl.TLSVersion.TLSv1_2:'TLSv1.2',ssl.TLSVersion.TLSv1_3:'TLSv1.3'}[version])
                        if version==ssl.TLSVersion.TLSv1_2:
                            self.assertIn(conn.sock.cipher()[0],('ECDHE-ECDSA-AES256-GCM-SHA384','ECDHE-ECDSA-AES128-GCM-SHA256'))
                        conn.request('GET','/')
                        result=conn.getresponse()
                        self.assertEqual(result.status,200)
                        self.assertIn('Sign in to management',result.read().decode())
                        self.assertIsNone(result.getheader('WWW-Authenticate'))

    def test_legacy_protocols_and_cbc_only_rejected(self):
        with fixture() as f:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore',DeprecationWarning)
                for version in (ssl.TLSVersion.TLSv1,ssl.TLSVersion.TLSv1_1,ssl.TLSVersion.TLSv1_2):
                    with self.subTest(version=version):
                        f.client.minimum_version=version
                        f.client.maximum_version=version
                        f.client.set_ciphers('ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0')
                        with self.assertRaises(ssl.SSLError):
                            f.request()
            f.client.maximum_version=ssl.TLSVersion.TLSv1_3
            f.client.minimum_version=ssl.TLSVersion.TLSv1_2
            f.client.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')
            # A successful request on the single-threaded fixture synchronizes
            # with earlier failed handshakes before inspecting server reports.
            self.assertEqual(f.request()[0],200)
            self.assertEqual(len(f.handshake_reports),3)
            self.assertTrue(all(isinstance(reason,str) and reason for reason in f.handshake_reports))


class WebLogin(unittest.TestCase):
    def test_password_retry_and_dashboard_cookie(self):
        with fixture() as f:
            status,h,body=f.request()
            self.assertEqual(status,200)
            self.assertIn('Sign in to management',body)
            self.assertIn('Administrator password',body)
            self.assertNotIn('WWW-Authenticate',h)
            self.assertNotIn(f.token,body+str(h))
            self.assertNotIn('Private dashboard',body)
            token=f.csrf()
            status,h,body=f.login(token,'incorrect fixture')
            self.assertEqual(status,401)
            self.assertNotIn('WWW-Authenticate',h)
            self.assertNotIn('Set-Cookie',h)
            self.assertIn('Sign-in failed',body)
            self.assertNotIn('incorrect fixture',body)
            status,h,body=f.login(token)
            self.assertEqual(status,303)
            self.assertEqual(h['Location'],'/')
            self.assertEqual(h['Cache-Control'],'no-store')
            self.assertTrue(all(part in h['Set-Cookie'] for part in ('__Host-pr0tect=','Path=/','Secure','HttpOnly','SameSite=Strict')))
            cookie=h['Set-Cookie'].split(';')[0]
            status,h,body=f.request(headers={'Cookie':cookie})
            self.assertEqual(status,200)
            self.assertEqual(body,f.page)
            self.assertEqual(f.request(headers={'Cookie':cookie,'Authorization':'Basic invalid','Sec-Fetch-Mode':'navigate'})[2],f.page)
            self.assertIn(f.token,h['Content-Security-Policy'])
            self.assertEqual(f.request('POST','/api','{}',{'Cookie':cookie,'Origin':f.url,'X-Token':f.token})[0],200)
            f.channel.sendall.assert_called_once_with(b'\0\0\0\x02{}')
            status,h,_=f.login(token)
            self.assertEqual(status,303)
            self.assertNotEqual(h['Set-Cookie'].split(';')[0],cookie)
            self.assertIn('Sign in to management',f.request(headers={'Cookie':cookie})[2])

    def test_cross_origin_csrf_host_and_unauthenticated_api(self):
        with fixture() as f:
            token=f.csrf()
            self.assertEqual(f.login(token,headers={'Origin':'https://example.invalid'})[0],403)
            self.assertEqual(f.login('bad-token')[0],403)
            self.assertEqual(f.request(headers={'Host':'example.invalid'})[0],403)
            self.assertEqual(f.request('POST','/api','{}',{'X-Token':f.token,'Origin':f.url})[0],401)
            _,h,_=f.login(token)
            cookie=h['Set-Cookie'].split(';')[0]
            for origin,csrf in (('https://example.invalid',f.token),(f.url,'wrong')):
                self.assertEqual(f.request('POST','/api','{}',{'Cookie':cookie,'Origin':origin,'X-Token':csrf})[0],403)
            self.assertEqual(f.request('POST','/api','{}',{'Cookie':cookie+'; '+cookie,'Origin':f.url,'X-Token':f.token})[0],401)
            f.channel.sendall.assert_not_called()

    def test_basic_compatibility_without_challenge(self):
        with fixture() as f:
            status,h,_=f.request(headers={'Authorization':'Basic invalid'})
            self.assertEqual(status,401)
            self.assertNotIn('WWW-Authenticate',h)
            auth='Basic '+base64.b64encode(('admin:'+f.password).encode()).decode()
            self.assertEqual(f.request(headers={'Authorization':auth})[2],f.page)
            self.assertIn('Sign in to management',f.request(headers={'Authorization':auth,'Sec-Fetch-Mode':'navigate'})[2])

    def test_mfa_gated_token_viewer_and_attempt_limit(self):
        with fixture(viewer=True) as f:
            self.assertIn('Temporary session token',f.request()[2])
            token=f.csrf()
            self.assertEqual(f.login(token,'wrong',username='admin')[0],401)
            _,h,_=f.login(token)
            cookie=h['Set-Cookie'].split(';')[0]
            self.assertEqual(f.request('POST','/install',b'x'*121,{'Cookie':cookie,'Origin':f.url,'X-Token':f.token})[0],403)
            f.channel.sendall.assert_not_called()
            for _ in range(7): self.assertEqual(f.login(token,'wrong')[0],401)
            self.assertEqual(f.login(token)[0],403)
            self.assertEqual(f.request(headers={'Cookie':cookie})[0],403)

    def test_logout_revokes_cookie_and_closes_session(self):
        with fixture() as f:
            _,h,_=f.login(f.csrf())
            cookie=h['Set-Cookie'].split(';')[0]
            status,h,_=f.request('POST','/api','{"op":"logout"}',{'Cookie':cookie,'Origin':f.url,'X-Token':f.token})
            self.assertEqual(status,200)
            self.assertIn('Max-Age=0',h['Set-Cookie'])
            self.assertTrue(f.server.completed)
            self.assertEqual(f.request(headers={'Cookie':cookie})[0],403)

    def test_expired_session(self):
        with fixture(expired=True) as f:
            self.assertEqual(f.request()[0],403)
            self.assertEqual(f.server.failures,0)


if __name__=='__main__':
    unittest.main()
