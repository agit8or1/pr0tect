"""Offline regression tests for Build 15. No network or installed disk required."""
import copy
import ipaddress as ip
import unittest
from unittest import mock
import edge
import lease
import router
import sensor
import uplink


class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.nics={'eth1':'02:00:00:00:00:01','eth2':'02:00:00:00:00:02'}
        self.a=dict(vlans=[dict(name='Guest',tag=30,address='172.20.30.1/24',relay='')],
                    ports={'web':[80,443]},schedules={'work':dict(days=['Mon','Fri'],start='08:00',end='18:00')},
                    paths=[dict(zone='Guest',source='172.20.30.0/24',dest='0.0.0.0/0',wan='eth1')])
        self.c=dict(wan='eth1',wanIP='192.168.44.2/24',gateway='192.168.44.1',lan='eth2',lanIP='172.20.10.1/24',
                    macs=self.nics,nat=True,advanced=self.a,aliases={'guests':['172.20.30.0/25']},
                    rules=[dict(zone='Guest',to='LAN',source='@guests',dest='172.20.10.5/32',proto='tcp',
                                port='@web',schedule='work',action='accept',log=True)],forwards=[])

    def test_zone_policy(self):
        router.validate(self.c,self.nics)
        policy=router.policy(self.c,None)
        self.assertIn('iifname "eth2.30" oifname "eth2" ip saddr @dst_guests',policy)
        self.assertIn('tcp dport { 80, 443 }',policy)
        self.assertIn('meta day { "Monday", "Friday" }',policy)
        self.assertIn('meta hour < "18:00"',policy)
        self.assertIn('limit rate 5/second log prefix',policy)
        self.assertTrue(any('meta hour' in x and 'limit rate' not in x and x.endswith('counter accept') for x in policy.splitlines()))
        self.assertNotIn('8443',policy)

    def test_tag_and_alias_rejection(self):
        with self.assertRaises(ValueError):
            router.validate(self.c,self.nics,('eth2.30',ip.IPv4Interface('10.0.2.1/24')))
        for patch in [dict(tag=4095),dict(tag=True),dict(name='LAN'),dict(address='172.20.10.2/24'),dict(relay='192.168.44.1')]:
            bad=copy.deepcopy(self.c)
            bad['advanced']['vlans'][0].update(patch)
            with self.assertRaises(ValueError):
                router.validate(bad,self.nics)
        for patch in [dict(zone='LAN'),dict(port='@invalid'),dict(schedule='never'),dict(log='yes'),dict(to='Guest')]:
            bad=copy.deepcopy(self.c)
            bad['rules'][0].update(patch)
            with self.assertRaises(ValueError):
                router.validate(bad,self.nics)

    def test_dhcp(self):
        env=dict(ip='10.0.2.15',subnet='255.255.255.0',router='10.0.2.2',lease='3600')
        self.assertEqual(lease.parse(env)['wanIP'],'10.0.2.15/24')
        with self.assertRaises(ValueError):
            lease.parse(dict(env,router='192.168.0.1'))
        self.a['vlans'][0]['relay']='172.20.10.2'
        router.validate(self.c,self.nics)
        self.assertIn('172.20.10.2',router.lan.settings(self.c)['relay'][0])
        self.assertNotIn('dns',router.lan.settings(self.c))

    def test_local_dns(self):
        self.c['dns']=['192.168.44.1']
        self.a['records']=[dict(name='office.home.arpa',address='172.20.10.11')]
        router.validate(self.c,self.nics)
        args=router.lan.settings(self.c)['dns'][1]
        self.assertIn('private-address: 10.0.0.0/8',args)
        self.assertTrue(any('office.home.arpa. 60 IN A 172.20.10.11' in v for v in args))
        self.a['records'][0]['name']='bad,host'
        with self.assertRaises(ValueError):
            router.validate(self.c,self.nics)

    @mock.patch('uplink.subprocess.run')
    def test_weighted_default(self,run):
        uplink.balance([['eth1','10.0.0.1'],['eth2','10.1.0.1']],{'eth1':3,'eth2':1},[0,1])
        self.assertEqual(run.call_args.args[0].count('nexthop'),2)
        self.assertIn('3',run.call_args.args[0])
        uplink.balance([['eth1','10.0.0.1'],['eth2','10.1.0.1']],{'eth1':3,'eth2':1},[1])
        self.assertNotIn('eth1',run.call_args.args[0])

    def test_inspection_approval(self):
        risk=dict(severity=8,exposed=True,exploited=True)
        x=dict(assets=[dict(host='172.20.10.8',product='web')],
               catalog=[dict(risk,id='web-alert',product='web',port=443),dict(risk,id='router-alert',product='linksys',port=80)],
               training=[dict(risk,recommend=True) for _ in range(3)],approved=['router-alert'])
        self.a['inspect']=x
        router.validate(self.c,self.nics)
        rules,proposals=sensor.compile_alerts(x)
        self.assertFalse(rules)
        self.assertEqual(len(proposals),1)
        self.assertIn('3/3',proposals[0]['model'])
        x['approved'].append('web-alert')
        self.assertIn('[172.20.10.8] 443',sensor.compile_alerts(x)[0][0])
        x['catalog'][0]['id']='bad";'
        with self.assertRaises(ValueError):
            router.validate(self.c,self.nics)

class ReputationTests(unittest.TestCase):
    setUp=EdgeTests.setUp
    def test_reputation_rule_order_and_scope(self):
        self.a['ipBlock']=dict(mode='block',ingress=['198.51.100.0/24'],egress=['203.0.113.10/32'])
        router.validate(self.c,self.nics)
        p=router.policy(self.c,None)
        self.assertIn('add set inet protect rep_ingress',p)
        self.assertIn('iifname "eth1" ip saddr @rep_ingress counter drop',p)
        self.assertIn('oifname "eth1" ip daddr @rep_egress counter drop',p)
        self.assertNotIn('iifname "eth2" ip saddr @rep_ingress',p)
        self.assertLess(p.index('@rep_ingress counter drop'),p.index('ct state established,related counter accept'))
        self.a['ipBlock']['mode']='log'
        p=router.policy(self.c,None)
        self.assertIn('p0rep-ingress-log',p)
        self.assertNotIn('@rep_ingress counter drop',p)
        self.assertNotIn('rep_ingress',router.policy(self.c,None,offline=True))

    def test_invalid_reputation(self):
        for value in ({'mode':'garbage','ingress':['192.0.2.0/24'],'egress':[]},
                      {'mode':'block','ingress':['0.0.0.0/0'],'egress':[]},
                      {'mode':'block','ingress':['0.0.0.0/1','128.0.0.0/1'],'egress':[]},
                      {'mode':'block','ingress':['192.0.2.0/24;accept'],'egress':[]},
                      {'mode':'block','ingress':[],'egress':[]}):
            self.a['ipBlock']=value
            with self.subTest(value=value),self.assertRaises(ValueError):
                router.validate(self.c,self.nics)


class WireGuardPeerTelemetry(unittest.TestCase):
    peers = [dict(public='peerA',address='172.18.1.2'),dict(public='peerB',address='172.18.1.3')]
    def test_configured_only_and_no_fabricated_counters(self):
        result=edge.wireguard_peer_status(self.peers,'peerA 999\npeerB 0\nrogue 999','peerA 12 34\nrogue 1 2',1000)
        self.assertEqual(result,[dict(publicKey='peerA',address='172.18.1.2',lastHandshake=999,rx=12,tx=34),
                                 dict(publicKey='peerB',address='172.18.1.3',lastHandshake=0,rx=None,tx=None)])
    def test_malformed_duplicate_future_and_overflow(self):
        result=edge.wireguard_peer_status(self.peers,'peerA 999\npeerA 998\npeerB 1301',
                                           'peerA -1 8\npeerB 18446744073709551616 0',1000)
        for peer in result:
            self.assertIsNone(peer['lastHandshake'])
            self.assertIsNone(peer['rx'])
            self.assertIsNone(peer['tx'])
    def test_unavailable_keeps_configured_peers(self):
        result=edge.wireguard_peer_status(self.peers,'','x'*65537,1000)
        self.assertEqual(len(result),2)
        self.assertTrue(all(p['lastHandshake'] is None and p['rx'] is None and p['tx'] is None for p in result))
