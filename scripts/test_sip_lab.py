import unittest
from sip_lab import Switch


class Signaling(unittest.TestCase):
    def setUp(self):
        self.pbx = Switch(5062)
        self.a,self.b = ('127.0.0.1',5100),('127.0.0.1',5101)
        for peer,ext in [(self.a,b'101'),(self.b,b'102')]:
            target,data = self.pbx.handle(self.message(b'REGISTER',ext),peer,ext)
            self.assertEqual(peer,target)
            self.assertTrue(data.startswith(b'SIP/2.0 200 OK'))

    def message(self,method,ext=b'101',body=b'',dest=b'102'):
        register = method==b'REGISTER'
        addr = b'127.0.0.1:5062'
        uri = addr if register else dest+b'@'+addr
        return b'\r\n'.join([
            method+b' sip:'+uri+b' SIP/2.0', b'Via: SIP/2.0/UDP 127.0.0.1:5100',
            b'From: <sip:'+ext+b'@127.0.0.1>', b'To: <sip:'+(ext if register else dest)+b'@127.0.0.1>',
            b'Contact: <sip:'+ext+b'@127.0.0.1>', b'Call-ID: fixture', b'CSeq: 1 '+method,
            b'Max-Forwards: 3',b'Content-Length: '+str(len(body)).encode(),b'',body])

    def test_registration_and_destination(self):
        for data,peer in [(self.message(b'REGISTER',b'102'),self.a),
                          (self.message(b'REGISTER'),self.b),
                          (self.message(b'INVITE',dest=b'103'),self.a),
                          (self.message(b'INVITE'),self.b),
                          (self.message(b'INVITE')+b'extra',self.a)]:
            with self.assertRaises(ValueError):
                self.pbx.handle(data,peer,b'101')
        self.assertFalse(self.pbx.events)

    def test_call_order_and_payload(self):
        marker = b'private-fixture-description'
        dest,data = self.pbx.handle(self.message(b'INVITE',body=marker),self.a,b'101')
        self.assertEqual(dest,self.b)
        self.assertTrue(data.endswith(marker))
        self.assertNotIn(marker.decode(),repr(vars(self.pbx)))
        self.assertIn(b'Max-Forwards: 2',data)
        for method in (b'BYE',b'ACK',b'INVITE'):
            with self.assertRaises(ValueError):
                self.pbx.handle(self.message(method),self.a,b'101')
        self.assertEqual(self.pbx.events,['INVITE'])
