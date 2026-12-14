"""Transport and metadata only. No claim of a full Nextcloud or sync-client test."""
import json
import unittest
import test_gateway
from pr0tect.monitor import Monitor
from pr0tect.policy import load_policy,METHODS
from pr0tect.profile import Invalid
from pr0tect.transport import MAX_REQUEST


def policy(path):
    routes = [dict(path=path,methods=['PROPFIND','PUT','MOVE','MKCOL'],max_bytes=MAX_REQUEST,
                   content_types=[])]
    raw = dict(tenant='atlas',service='portal',mode='monitor',version=1,routes=routes)
    return load_policy(json.dumps(raw).encode(),'atlas')


class WebDAV(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_gateway.GatewayTests.asyncSetUp
    call = test_gateway.GatewayTests.call
    decisions = test_gateway.GatewayTests.decisions
    raw = test_gateway.GatewayTests.raw

    async def test_upload_segments(self):
        path = '/remote.php/dav/uploads/lab/session/1'
        self.gateway.monitor = Monitor(dict(revision=1,policy=policy(path)))
        for method,body in [('PROPFIND',b'<propfind/>'),('MKCOL',b''),('PUT',b'X'*65536),
                            ('PUT',b'Y'*65537),('PUT',b'Z'*MAX_REQUEST),('MOVE',b'')]:
            status,_,content = await self.call(method,path+'?token=private-test',body,
                      {'Destination':'https://portal.atlas.example/private-test','Depth':'1'})
            self.assertEqual(status,200)
            self.assertEqual(content,body or b'lab response')
            record = self.decisions()[0]
            self.assertEqual(record['method'],method)
            self.assertEqual(record['matches'],[])
            self.assertEqual(record['gaps'],['inspection_budget'] if len(body)>65536 else [])
            self.assertNotIn('private-test',json.dumps(record))
        header = f'PUT {path} HTTP/1.1\r\nHost: portal.atlas.example\r\nContent-Length: {MAX_REQUEST+1}\r\n\r\n'
        self.assertTrue((await self.raw(header.encode())).startswith(b'HTTP/1.1 413 '))
        self.assertEqual(self.decisions()[0]['gaps'],['request_limit'])


class Paths(unittest.TestCase):
    def test_paths_and_redaction(self):
        for value in ('/','/index.php','/wp-admin/admin-ajax.php','/wp-login.php','/remote.php/dav/'):
            policy(value)
        for value in ('/..','/a/./b','//','/.hidden','/x.php.php','/x.php?y','/a%20b','/x#frag','/x.php;z'):
            with self.assertRaises(Invalid):
                policy(value)
        self.assertNotIn('PROPFIND',METHODS)
        monitor = Monitor(dict(revision=1,policy=policy('/remote.php/dav/')))
        actual = monitor.inspect(b'PROPFIND',b'/remote.php/dav/private-file',[],0,'127.0.0.1')
        self.assertEqual(actual['method'],'PROPFIND')
        self.assertIsNone(actual['route'])
        self.assertNotIn('private-file',json.dumps(actual))
