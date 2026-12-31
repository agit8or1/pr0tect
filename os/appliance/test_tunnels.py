import unittest
import router,tunnels

class Profiles(unittest.TestCase):
    def setUp(self):
        self.c=dict(wan='eth0',lan='eth1',macs={'eth0':'02:00:00:00:00:01','eth1':'02:00:00:00:00:02'},
                    wanIP='192.0.2.2/24',gateway='192.0.2.1',lanIP='192.168.3.1/24',nat=True,rules=[],forwards=[],
                    advanced=dict(ipsec=dict(endpoint='198.51.100.10',address='172.18.2.1/30'),
                    openvpn=dict(endpoint='198.51.100.10',address='172.18.1.1/30',role='client',fingerprint=':'.join(['AA']*32))))
    def test_profiles(self):
        router.validate(self.c,self.c['macs'])
        self.assertEqual(tunnels.addresses(self.c['advanced']['ipsec']),('172.18.2.1','172.18.2.2'))
        policy=router.policy(self.c,None)
        for term in ['ip protocol esp','udp dport { 500, 4500 }','udp sport 1194 udp dport 1194','ipsec0','tun0']:
            self.assertIn(term,policy)
    def test_invalid_input(self):
        for key,value in [('endpoint','0.0.0.0'),('address','172.18.2.2/30'),('address','172.18.1.1/24'),
                          ('role','other'),('fingerprint','wrong'),('privateKey','unexpected')]:
            with self.subTest(key=key):
                old=self.c['advanced']['openvpn']
                self.c['advanced']['openvpn']=dict(old,**{key:value})
                with self.assertRaises(ValueError):router.validate(self.c,self.c['macs'])
                self.c['advanced']['openvpn']=old
    def test_reserved_ports(self):
        for port in (1194,500,4500):
            self.c['forwards']=[dict(external=port)]
            with self.assertRaises(ValueError):tunnels.validate(self.c)
