import http.client
import http.server
import json
import threading
import unittest
from unittest.mock import patch

from pilot_support import Pilot
from pr0tect import advisory_ai as ai
from pr0tect.mail_lab import contexts
from pr0tect.profile import Invalid
from pr0tect.validation import assessment,evaluate


class ProviderTests(Pilot,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.prepare()
        self.key = evaluate(self.inv,'portal',self.raw)['id']
        self.scope = self.inv,'portal',self.key

    def enable(self,provider='alpha',price=3,cents=6,limit=500):
        return ai.configure(self.inv,'portal',provider,'https://'+provider+'.test',price,cents,limit)

    def test_default_and_revocation(self):
        with patch.object(ai,'_post') as post:
            self.assertEqual(ai.consult(*self.scope,'anything')['reason'],'disabled')
            self.enable()
            approval = ai.preview(*self.scope)['approval']
            self.enable('beta')
            with self.assertRaises(Invalid):
                ai.consult(*self.scope,approval)
            ai.configure(self.inv,'portal','local')
            self.assertEqual(ai.consult(*self.scope,approval)['source'],'local')
            post.assert_not_called()

    def test_budget_and_error(self):
        self.enable()
        with patch.object(ai,'_post',side_effect=[TimeoutError(),b'{"advice":"approve"}']) as post:
            first = ai.preview(*self.scope)
            self.assertEqual(ai.consult(*self.scope,first['approval'])['source'],'local')
            with self.assertRaises(Invalid):
                ai.consult(*self.scope,first['approval'])
            self.enable('beta')
            second = ai.preview(*self.scope)
            self.assertEqual(second['remaining_cents'],3)
            self.assertEqual(ai.consult(*self.scope,second['approval'])['source'],'local')
            self.assertEqual(ai.consult(*self.scope,second['approval'])['reason'],'limit')
            self.assertEqual(post.call_count,2)
        self.enable(cents=100,limit=first['bytes']*3-1)
        self.assertEqual(ai.preview(*self.scope)['reason'],'limit')

    def test_limits_and_origin(self):
        for origin in ('http://other.test','https://u@private.test','https://name.test/path','https://bad.test:443'):
            with self.assertRaises(Invalid):
                ai.configure(self.inv,'portal','alpha',origin,1,1,500)
        for price in (0,True,8):
            with self.assertRaises(Invalid):
                self.enable(price=price)
        self.enable(limit=1)
        with patch.object(ai,'_post') as post:
            self.assertEqual(ai.consult(*self.scope,'x')['reason'],'limit')
            post.assert_not_called()

    def test_quarantine_cannot_be_overridden(self):
        report = evaluate(self.inv,'portal',json.dumps(dict(self.rule,methods=['GET'])).encode())
        self.assertEqual(report['status'],'quarantined')
        self.enable()
        scope = self.inv,'portal',report['id']
        with patch.object(ai,'_post',return_value=b'{"advice":"review"}'):
            result = ai.consult(*scope,ai.preview(*scope)['approval'])
            self.assertEqual(result['advice'],'hold')
        self.assertEqual(assessment(*scope),report)

    def test_https_loopback(self):
        self.enable()
        received = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                received.append((self.path,self.rfile.read(int(self.headers['Content-Length']))))
                self.send_response(200 if len(received)==1 else 307)
                self.send_header('Content-Type','application/json')
                self.send_header('Location','https://unused.test')
                self.end_headers()
                self.wfile.write(b'{"advice":"hold"}')

        tls,trust = contexts()
        with http.server.HTTPServer(('127.0.0.1',0),Handler) as server:
            server.socket = tls.wrap_socket(server.socket,server_side=True)
            thread = threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            constructor = http.client.HTTPSConnection
            def loopback(host,**opts):
                self.assertEqual(host,'alpha.test')
                return constructor('localhost',server.server_port,context=trust,timeout=4)
            try:
                with patch.object(ai,'HTTPSConnection',side_effect=loopback):
                    for expected in ('alpha','local'):
                        plan = ai.preview(*self.scope)
                        result = ai.consult(*self.scope,plan['approval'])
                        self.assertEqual(result['source'],expected)
                        self.assertEqual(received[-1][0],'/v1/review')
                        self.assertEqual(json.loads(received[-1][1]),plan['payload'])
                        self.assertTrue(all(type(v) is bool for v in plan['payload'].values()))
                        self.assertNotIn(b'atlas',received[-1][1])
                    self.assertEqual(len(received),2)
            finally:
                server.shutdown()
                thread.join(4)

    def test_customer_budgets_are_independent(self):
        from lab_support import Account,save
        from pr0tect.lab import HOST,profile
        self.enable(cents=3)
        with Account(self.home/'harbor','harbor').open() as other:
            save(other,profile(HOST,8443).replace(b'"atlas"',b'"harbor"'))
            ai.configure(other,'portal','beta','https://beta.test',3,3,500)
            with patch.object(ai,'assessment',return_value=assessment(*self.scope)), \
                    patch.object(ai,'_post',return_value=b'{"advice":"hold"}') as post:
                other_scope = other,'portal',self.key
                atlas = ai.preview(*self.scope)
                with self.assertRaises(Invalid):
                    ai.consult(*other_scope,atlas['approval'])
                ai.consult(*self.scope,atlas['approval'])
                self.assertEqual(ai.preview(*self.scope)['reason'],'limit')
                harbor = ai.preview(*other_scope)
                self.assertEqual(harbor['remaining_cents'],3)
                ai.consult(*other_scope,harbor['approval'])
                self.assertEqual([c.args[0] for c in post.call_args_list],['alpha.test','beta.test'])
