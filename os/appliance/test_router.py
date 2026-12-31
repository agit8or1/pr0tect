"""Offline checks. No host network changes."""
import copy
import ipaddress
import sys
from pathlib import Path
import unittest
import tempfile
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent))
import router


class RouterChecks(unittest.TestCase):
    def setUp(self):
        self.nic={'eth0':'00:10:20:30:40:50','eth1':'00:10:20:30:40:51','eth2':'00:10:20:30:40:52'}
        self.mgmt=('eth0',ipaddress.IPv4Interface('10.0.2.15/24'))
        self.c=dict(wan='eth1',lan='eth2',wanIP='192.168.44.2/24',lanIP='172.20.10.1/24',
                    gateway='192.168.44.1',nat=True,macs={k:self.nic[k] for k in ('eth1','eth2')},
                    rules=[dict(source='172.20.10.0/24',dest='0.0.0.0/0',proto='tcp',port=p,action=a)
                           for p,a in [(8888,'drop'),(None,'accept')]],
                    forwards=[dict(source='192.168.44.0/24',proto='tcp',external=8080,host='172.20.10.2',internal=80)])

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            nic=path/'eth1'
            (nic/'statistics').mkdir(parents=True)
            (nic/'device').mkdir()
            for file,value in {'type':'1','flags':'0x1','carrier':'1','address':'00:10:20:30:40:51','operstate':'up','speed':'1000',
                               'duplex':'full','mtu':'1500','statistics/rx_errors':'4'}.items():
                (nic/file).write_text(value)
            with patch.object(router,'SYS',path), patch('router.subprocess.check_output',
                    return_value='[{"ifname":"eth1","addr_info":[{"family":"inet","local":"192.0.2.2","prefixlen":24}]}]'):
                found=router.interface_inventory()[0]
                self.assertEqual(found['ipv4'],['192.0.2.2/24'])
                self.assertEqual(found['speed'],1000)
                self.assertEqual(found['rx_errors'],4)
                self.assertIsNone(found['tx_dropped'])
            with patch.object(router,'SYS',path), patch('router.subprocess.check_output',side_effect=OSError):
                self.assertIsNone(router.interface_inventory()[0]['ipv4'])

    def test_policy(self):
        router.validate(self.c,self.nic,self.mgmt)
        p=router.policy(self.c,self.mgmt)
        self.assertEqual(p.count('policy drop'),3)
        self.assertIn('dnat ip to 172.20.10.2:80',p)
        self.assertIn('masquerade',p)
        self.assertLess(p.index('8888 counter drop'),p.index('ip protocol tcp counter accept'))
        self.assertNotIn('masquerade',router.policy(dict(self.c,nat=False),self.mgmt))
        self.assertNotIn('8443',router.policy(self.c,None))
        self.assertNotIn('accept',router.policy(None,None))

    def test_invalid_config(self):
        for d in [dict(nat='yes'),dict(wan='eth2'),dict(wanIP='10.0.2.1/24',gateway='10.0.2.2'),
                  dict(gateway='192.168.44.2'),dict(macs={}),dict(forwards=self.c['forwards']*2),
                  dict(lanIP='192.168.44.10/24'),dict(rules=self.c['rules']*33)]:
            with self.subTest(d=d), self.assertRaises(ValueError):
                router.validate(dict(self.c,**d),self.nic,self.mgmt)

    def test_bad_rules(self):
        for key,fields in [('rules',dict(action='unknown',proto='ssh',port=0,source='0.0.0.0/0',dest='invalid')),
                           ('forwards',dict(internal=True,external=8443,host='10.1.1.2',proto='icmp'))]:
            for field,value in fields.items():
                c=copy.deepcopy(self.c)
                c[key][0][field]=value
                with self.subTest(field=field),self.assertRaises(ValueError):
                    router.validate(c,self.nic,self.mgmt)

    def test_stale_revision_and_expired_trial(self):
        r=object.__new__(router.Router)
        r.revision=3
        r.until=50
        with self.assertRaises(ValueError):
            r.rpc(dict(op='apply',revision=2,config=None))
        with patch('router.time.monotonic',return_value=51), self.assertRaises(ValueError):
            r.rpc(dict(op='confirm',revision=3))

    def test_admin_placement(self):
        shared=('eth2',router.address(self.c['lanIP']))
        router.validate(self.c,self.nic,shared)
        router.validate(self.c,self.nic,('eth2.30',self.mgmt[1]))
        for invalid in [('eth1',self.mgmt[1]),('eth1.30',self.mgmt[1]),
                        ('eth2',self.mgmt[1]),('eth2.30',shared[1])]:
            with self.assertRaises(ValueError):
                router.validate(self.c,self.nic,invalid)
        p=router.policy(self.c,('eth2.30',self.mgmt[1]))
        self.assertIn('iifname "eth2.30" ip saddr 10.0.2.0/24',p)
        self.assertFalse(any('"eth1"' in line and '8443' in line for line in p.splitlines()))

    def test_standby(self):
        self.nic['eth3']='00:10:20:30:40:53'
        self.c['macs']['eth3']=self.nic['eth3']
        self.c.update(backups=[dict(nic='eth3',address='10.44.0.15/24',gateway='10.44.0.2')],
                      static=[dict(nic='eth3',dest='10.90.0.0/16',via='10.44.0.2')])
        self.c['rules'][0]['via']='eth3'
        self.c['forwards'][0]['via']='eth3'
        router.validate(self.c,self.nic,self.mgmt)
        p=router.policy(self.c,self.mgmt)
        self.assertEqual(p.count('counter masquerade'),2)
        self.assertEqual(p.count('8888 counter drop'),1)
        self.assertIn('iifname "eth3" ip daddr 10.44.0.15',p)
        for key,new in [('static',[dict(nic='eth3',dest='10.0.2.0/24',via='10.44.0.2')]),
                        ('static',[dict(nic='eth3',dest='10.90.0.0/16',via='10.45.0.2')]),
                        ('backups',self.c['backups']*2),('macs',{})]:
            with self.assertRaises(ValueError):
                router.validate(dict(self.c,**{key:new}),self.nic,self.mgmt)

    def test_failover(self):
        for active,streaks,result in [(0,[-2,9],0),(0,[-3,2],1),(1,[3,5],1),(1,[4,5],0),
                                      (0,[-3,-5],None),(None,[1,2],1),(2,[4,4,6,3],0)]:
            self.assertEqual(router.uplink.select(active,streaks),result)

    def services(self):
        self.c.update(dns=['192.168.44.1'],dhcp=dict(start='172.20.10.50',end='172.20.10.100',minutes=60,
            reservations=[dict(mac='02:00:00:00:00:01',address='172.20.10.2')]))

    def test_lan_services(self):
        self.assertNotIn('dport 53',router.policy(self.c,None))
        self.services()
        router.validate(self.c,self.nic,self.mgmt)
        svc=router.lan.settings(self.c)
        self.assertIn('interface eth2',svc['dhcp'][1])
        self.assertIn('forward-first: no',svc['dns'][1])
        self.assertIn('opt dns 172.20.10.1',svc['dhcp'][1])
        p=router.policy(self.c,self.mgmt)
        self.assertIn('iifname "eth2" udp sport 68 udp dport 67',p)
        self.assertIn('oifname "eth1" ip daddr 192.168.44.1 udp dport 53',p)
        for line in p.splitlines():
            if 'input iifname "eth1"' in line:
                self.assertNotIn('dport 53',line)
                self.assertNotIn('dport 67',line)

    def test_offline_lan_policy_is_fail_closed(self):
        self.services()
        p=router.policy(self.c,self.mgmt,offline=True)
        self.assertIn('udp sport 68 udp dport 67',p)
        self.assertIn('tcp dport 8443',p)
        self.assertNotIn('masquerade',p)
        self.assertNotIn('dnat',p)
        self.assertNotIn('forward iifname',p)
        self.assertIn('forward counter drop',p)

    def test_pool_rejections(self):
        self.services()
        d=self.c['dhcp']
        for invalid in [dict(start='172.20.10.1'),dict(start='172.20.10.2'),dict(end='172.20.10.255'),
                        dict(end='172.20.10.12'),dict(minutes=True),dict(minutes=0),
                        dict(reservations=d['reservations']*2),
                        dict(reservations=[dict(mac='ff:ff:ff:ff:ff:ff',address='172.20.10.3')])]:
            with self.assertRaises(ValueError):
                router.validate(dict(self.c,dhcp={**d,**invalid}),self.nic,self.mgmt)
        for invalid in [[],['10.0.2.1'],['127.0.0.1'],['172.20.10.3'],['192.168.44.2'],['1.2.3.4#5353']]:
            with self.assertRaises(ValueError):
                router.validate(dict(self.c,dns=invalid),self.nic,self.mgmt)

    def test_aliases(self):
        self.c['rules'][0]['dest']='@private'
        for aliases in [{},{'private':[]},{'private':['172.20.1.0/24;']},{'bad-name':['1.2.3.4']}]:
            with self.assertRaises(ValueError):
                router.validate(dict(self.c,aliases=aliases),self.nic,self.mgmt)
        self.c['aliases']={'private':['10.0.0.0/8','10.2.0.0/16','172.16.0.0/12']}
        router.validate(self.c,self.nic,self.mgmt)
        p=router.policy(self.c,None)
        self.assertIn('ip daddr @dst_private',p)
        self.assertNotIn('10.2.0.0/16',p)

class ManagementReachability(unittest.TestCase):
    def test_routed_scope_and_gateway(self):
        addr=router.address('172.29.80.50/24')
        gateway,sources=router.management_route(addr,'172.29.80.1',['10.20.30.0/24','100.64.10.12/32'])
        self.assertEqual(str(gateway),'172.29.80.1')
        p=router.policy(None,('eth0',addr,sources))
        self.assertIn('ip saddr 10.20.30.0/24 ip daddr 172.29.80.50 tcp dport 8443',p)
        self.assertIn('ip daddr 100.64.10.12/32 tcp sport 8443',p)
        self.assertIn('ip saddr 172.29.80.0/24',p)
        self.assertNotIn('0.0.0.0/0',p)
        self.assertNotIn('forward counter accept',p)
        for gateway,sources in [('', ['10.0.0.1/32']),('172.29.80.50',['10.0.0.1/32']),
            ('172.29.81.1',['10.0.0.1/32']),('172.29.80.1',['0.0.0.0/0']),
            ('172.29.80.1',['8.8.8.8/32']),('172.29.80.1',['172.29.80.0/24']),
            ('172.29.80.1',['10.0.0.0/8','10.0.0.1/32'])]:
            with self.subTest(gateway=gateway,sources=sources),self.assertRaises(ValueError):
                router.management_route(addr,gateway,sources)

    def test_automatic_management_scope_covers_private_not_public(self):
        for value in ('172.29.80.50/24','10.41.5.5/30','10.41.5.5/8','192.168.75.10/16'):
            with self.subTest(value=value):
                addr=router.address(value)
                remote=router.private_management_sources(addr)
                self.assertFalse(any(n.overlaps(addr.network) for n in remote))
                self.assertEqual(set(ipaddress.collapse_addresses([addr.network,*remote])),
                                 set(router.MANAGEMENT_PRIVATE))
                self.assertLessEqual(len(remote),25)
                gateway=next(host for host in addr.network.hosts() if host!=addr.ip)
                g,sources=router.management_route(addr,str(gateway),list(map(str,remote)))
                self.assertEqual(g,gateway)
                self.assertEqual(sources,remote)
                mgmt=('eth0',addr,sources)
                self.assertEqual(set(router.mgmt_sources(mgmt)),set(router.MANAGEMENT_PRIVATE))
                p=router.policy(None,mgmt)
                for source in router.MANAGEMENT_PRIVATE:
                    self.assertIn(f'iifname "eth0" ip saddr {source} ip daddr {addr.ip} tcp dport 8443',p)
                    self.assertIn(f'iifname "eth0" ip saddr {source} ip daddr {addr.ip} icmp type echo-request',p)
                    self.assertIn(f'oifname "eth0" ip saddr {addr.ip} ip daddr {source} icmp type echo-reply',p)
                self.assertNotIn('0.0.0.0/0',p)
                self.assertNotIn('forward counter accept',p)
                self.assertNotIn('iifname "eth1"',p)
        addr=router.address('172.29.80.50/24')
        automatic=list(map(str,router.private_management_sources(addr)))
        for bad in (automatic+['8.8.8.8/32'], automatic+['10.0.0.1/32'], automatic[::-1]):
            with self.assertRaises(ValueError):
                router.management_route(addr,'172.29.80.1',bad)
        self.assertEqual(router.management_route(addr,'',[]),(None,()))
        local=router.policy(None,('eth0',addr,()))
        self.assertIn('ip saddr 172.29.80.0/24',local)
        self.assertNotIn('100.64.0.0/10',local)

    def test_auto_management_route_overlap_retains_safe_validation(self):
        fixture=RouterChecks()
        fixture.setUp()
        addr=router.address('10.41.5.5/24')
        scope=router.private_management_sources(addr)
        # A management-only route must never take over a configured data
        # interface. The console can apply the routing change separately.
        with self.assertRaisesRegex(ValueError,'Use the local console'):
            router.validate(fixture.c,fixture.nic,('eth0',addr,scope))

    def test_wan_recovery_exact_client(self):
        addr=router.address('172.29.80.50/24')
        source=router.wan_admin_source('10.10.10.3')
        m=('eth0',addr,(source,),'wan')
        p=router.policy(None,m,bootstrap={'wan':'eth0'})
        self.assertIn('ip saddr 10.10.10.3/32 ip daddr 172.29.80.50 tcp dport 8443',p)
        self.assertNotIn('ip saddr 172.29.80.0/24',p)
        self.assertIn('udp sport 67 udp dport 68',p)
        self.assertNotIn('forward counter accept',p)
        for value in ('0.0.0.0/0','10.0.0.0/8','127.0.0.1','224.0.0.1'):
            with self.subTest(value=value),self.assertRaises(ValueError):
                router.wan_admin_source(value)
        self.assertNotIn('8443',router.policy(None,None))
