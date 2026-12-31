import contextlib
import io
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parent))
import console


class LoginChecks(TestCase):
    def test_enroll_then_check_login(self):
        word='local fixture phrase 087'
        with TemporaryDirectory() as d, patch.object(console,'DB',Path(d)/'admin.bin'), \
                patch.object(console,'password',side_effect=['short',word,'different',word,word,word,'wrong',word]), \
                patch('builtins.input',side_effect=['wrong','admin','admin']), \
                patch.object(console.time,'sleep') as delay, patch.object(console.os,'sync'), \
                contextlib.redirect_stdout(io.StringIO()):
            console.login(contextlib.nullcontext)
            record=console.DB.read_bytes()
            self.assertEqual(len(record),48)
            self.assertNotIn(word.encode(),record)
            self.assertEqual([c.args[0] for c in delay.call_args_list],[2,4])

    def test_damaged_record_does_not_reset(self):
        with TemporaryDirectory() as d, patch.object(console,'DB',Path(d)/'admin.bin'):
            console.DB.write_bytes(b'bad')
            with self.assertRaises(RuntimeError):
                console.login(contextlib.nullcontext)


class ManagementListener(TestCase):
    def test_reopen_after_rejection_without_sharing_live_port(self):
        import socket
        import ui

        with socket.socket() as first, socket.socket() as client:
            ui.bind_management(first, ('127.0.0.1', 0))
            first.listen(1)
            address = first.getsockname()
            with socket.socket() as duplicate, self.assertRaises(OSError):
                ui.bind_management(duplicate, address)
            client.settimeout(3)
            client.connect(address)
            with first.accept()[0] as accepted:
                accepted.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b'')
        with socket.socket() as second:
            ui.bind_management(second, address)
            second.listen(1)


class NetworkWizard(TestCase):
    def setUp(self):
        self.nics={'eth0':'52:54:00:00:00:01','eth1':'52:54:00:00:00:02','eth2':'52:54:00:00:00:03'}

    def test_passphrase_rules(self):
        self.assertTrue(console.strong('simple long phrase'))
        self.assertTrue(console.strong('  a phrase with spaces  '))
        for value in ('short',' '*18,'aaaaaaaaaaaaaaaa','abcabcabcabcabcabc'):
            self.assertFalse(console.strong(value))

    def test_dhcp_and_static_wizard_routes(self):
        import router
        for answers,mode in [(['1','2','1','192.168.10.1/24','n'],True),
                             (['eth0','eth1','2','192.0.2.2/30','192.0.2.1','192.168.10.1/24','y','192.168.10.100','192.168.10.150','1.1.1.1'],False)]:
            with self.subTest(mode=mode),patch('builtins.input',side_effect=answers),contextlib.redirect_stdout(io.StringIO()):
                c=console.collect_network(self.nics)
                self.assertEqual(c['advanced']['dhcpWAN'],mode)
                self.assertEqual(c['lan'],'eth1')
                self.assertEqual(c['rules'],[])
                router.validate(c,self.nics)

    def test_cancel_no_mutation(self):
        from unittest.mock import Mock
        net=Mock();net.live=None
        router=Mock();router.ports.return_value=self.nics
        with patch('builtins.input',side_effect=['']),contextlib.redirect_stdout(io.StringIO()):
            console.setup(net,router)
        net.switch.assert_not_called();net.persist.assert_not_called()

    def test_confirm_and_decline_trial(self):
        from unittest.mock import Mock
        for keep in ('y','n'):
            net=Mock();net.live=None
            router=Mock();router.ports.return_value=self.nics
            with patch('builtins.input',side_effect=['1','2','1','192.168.10.1/24','n','y',keep]),patch.object(console.signal,'alarm'),contextlib.redirect_stdout(io.StringIO()):
                console.setup(net,router)
            self.assertEqual(net.switch.call_count,1)
            self.assertEqual(net.persist.call_count,1 if keep=='y' else 0)
            self.assertEqual(net.rollback.call_count,0 if keep=='y' else 1)

    def test_adapter_ids_do_not_change_and_mac_selection(self):
        with patch('builtins.input',side_effect=['1','2']),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(console.choose_nic(self.nics,'LAN',exclude='eth0'),'eth1')
            self.assertIn('1.  eth0',output.getvalue())
            self.assertIn('2.  eth1',output.getvalue())
            self.assertIn('already assigned to WAN',output.getvalue())
        with patch('builtins.input',return_value='52:54:00:00:00:03'),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(console.choose_nic(self.nics,'WAN'),'eth2')
        self.assertEqual(console.adapter_order({'eth10':'a','eth2':'b','eth0':'c'}),['eth0','eth2','eth10'])

    def test_menu_order(self):
        from types import SimpleNamespace
        with patch('builtins.input',return_value='0'),contextlib.redirect_stdout(io.StringIO()) as output:
            console.menu(25,'A',SimpleNamespace(live=None))
        import re
        self.assertEqual([int(n) for n in re.findall(r'(?:^ {2,}| {3,})(\d+)  ',output.getvalue(),re.M)],list(range(17)))

    def test_same_roles_preserves_existing_rules_and_defaults(self):
        c=dict(wan='eth0',lan='eth1',wanIP='192.0.2.10/24',gateway='192.0.2.1',lanIP='192.168.10.1/24',
               nat=False,rules=[{'example':'retained'}],forwards=[],macs={i:self.nics[i] for i in ('eth0','eth1')},
               advanced={'dhcpWAN':False})
        with patch('builtins.input',side_effect=['','','','','','','n']),contextlib.redirect_stdout(io.StringIO()):
            result=console.collect_network(self.nics,c)
        self.assertEqual(result,c)
        self.assertIsNot(result,c)

    def test_prefix_retry_and_dotted_netmask(self):
        with patch('builtins.input',side_effect=['999.1.1.1','192.168.10.1','255.255.255.0']),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(console.ask_prefix('LAN: ',private=True),'192.168.10.1/24')
        with patch('builtins.input',side_effect=['192.168.10.0/24','192.168.11.1/24']),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(console.ask_prefix('LAN: ',private=True),'192.168.11.1/24')

class FirstRunRegression(TestCase):
    def test_owner_web_password(self):
        import base64, ui
        salt=b'a'*16; word='correct horse sample phrase'
        verifier=salt+console.derive(word,salt)
        basic=lambda name,password:'Basic '+base64.b64encode((name+':'+password).encode()).decode()
        self.assertTrue(ui.credential_matches(basic('admin',word),'admin',None,verifier))
        self.assertFalse(ui.credential_matches(basic('admin','bad password indeed'),'admin',None,verifier))
        self.assertFalse(ui.credential_matches(basic('viewer',word),'admin',None,verifier))
        self.assertFalse(ui.credential_matches('Basic !bad!','admin',None,verifier))
        self.assertTrue(ui.credential_matches(basic('admin','token'),'admin','token'))
        self.assertFalse(ui.credential_matches(basic('admin',word),'admin','token'))

    def test_single_nic_management_persists_and_checks_mac(self):
        import router
        from types import SimpleNamespace
        net=SimpleNamespace(live=None,writable=contextlib.nullcontext)
        with TemporaryDirectory() as d,patch.object(console,'MGMT',Path(d)/'management.json'),patch.object(router,'ports',return_value={'enp1s0':'52:54:00:00:00:01'}),patch.object(console.os,'sync'),patch('builtins.input',side_effect=['','172.29.80.50','','','y']),contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(console.setup(net,router))
            self.assertEqual(console.management_profile(router),dict(nic='enp1s0',mac='52:54:00:00:00:01',address='172.29.80.50/24',gateway='',sources=[]))
            self.assertIsNone(net.live)
            with patch.object(router,'ports',return_value={'enp1s0':'52:54:00:00:00:02'}):
                self.assertIsNone(console.management_profile(router))


    def test_management_gateway_needs_no_remote_cidr_input(self):
        import router
        from types import SimpleNamespace
        net=SimpleNamespace(live=None,writable=contextlib.nullcontext)
        with TemporaryDirectory() as d,patch.object(console,'MGMT',Path(d)/'management.json'),patch.object(router,'ports',return_value={'eth0':'52:54:00:00:00:01'}),patch.object(console.os,'sync'),patch('builtins.input',side_effect=['','172.29.80.50/24','172.29.81.1','172.29.80.1','y']) as answers,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(console.setup_management(net,router))
            self.assertEqual(answers.call_count,5)
            self.assertNotIn('CIDRs',' '.join(str(call.args) for call in answers.call_args_list))
            self.assertIn('Invalid management route',out.getvalue())
            self.assertIn('all private LAN and VPN client networks',out.getvalue())
            self.assertIn('Public source addresses are not included',out.getvalue())
            self.assertIsNone(net.live)
            saved=console.management_profile(router)
            self.assertEqual(saved['gateway'],'172.29.80.1')
            self.assertEqual(saved['sources'],list(map(str,router.private_management_sources(router.address(saved['address'])))))

    def test_reconfigure_keeps_gateway_and_requires_confirmation(self):
        import json,router
        from types import SimpleNamespace
        net=SimpleNamespace(live=None,writable=contextlib.nullcontext)
        previous=dict(nic='eth0',mac='52:54:00:00:00:01',address='172.29.80.50/24',gateway='172.29.80.1',sources=['10.41.5.5/32'])
        with TemporaryDirectory() as d,patch.object(console,'MGMT',Path(d)/'management.json'),patch.object(router,'ports',return_value={'eth0':previous['mac']}),patch.object(console.os,'sync'),contextlib.redirect_stdout(io.StringIO()) as out:
            console.MGMT.write_text(json.dumps(previous))
            with patch('builtins.input',side_effect=['','','','n']):
                self.assertFalse(console.setup_management(net,router))
            self.assertEqual(console.management_profile(router),previous)
            self.assertIn('replaces the previously restricted remote source list',out.getvalue())
            with patch('builtins.input',side_effect=['','','','y']):
                self.assertTrue(console.setup_management(net,router))
            self.assertEqual(console.management_profile(router)['gateway'],previous['gateway'])
            self.assertGreater(len(console.management_profile(router)['sources']),8)
            with patch('builtins.input',side_effect=['','','-','y']):
                self.assertTrue(console.setup_management(net,router))
            self.assertEqual(console.management_profile(router)['gateway'],'')
            self.assertEqual(console.management_profile(router)['sources'],[])


class OperatorGuideTests(TestCase):
    def test_read_only_help(self):
        import router
        with patch.object(console,'management_profile',return_value=dict(nic='eth0',address='172.29.80.50/24',gateway='172.29.80.1',sources=['10.50.0.2/32'])),patch('builtins.input',side_effect=['2','','']),contextlib.redirect_stdout(io.StringIO()) as out:
            console.operator_help(router)
        self.assertIn('10.50.0.2/32',out.getvalue())
        self.assertIn('TCP 8443',out.getvalue())
