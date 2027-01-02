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


class LiveStatus(unittest.TestCase):
    profile = dict(endpoint='198.51.100.10', address='172.18.2.1/30')
    parent = ("peer: #2, ESTABLISHED, IKEv2, 0123456789abcdef_i* 0123456789abcdef_r\n"
              "  local  '172.18.2.1' @ 192.0.2.2[4500]\n"
              "  remote '172.18.2.2' @ 198.51.100.10[4500]\n")
    child = "  link: #3, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n"
    def test_exact_authenticated_peer(self):
        self.assertEqual(tunnels.ipsec_peer_state(self.parent+self.child,self.profile),'established')
        self.assertEqual(tunnels.ipsec_peer_state(self.parent,self.profile),'ike-only')
        self.assertEqual(tunnels.ipsec_peer_state('',self.profile),'not-observed')
        self.assertEqual(tunnels.ipsec_peer_state(self.parent.replace('198.51.100.10','198.51.100.11')+self.child,self.profile),'not-observed')
        self.assertEqual(tunnels.ipsec_peer_state(self.parent.replace("'172.18.2.2'","'172.18.2.3'")+self.child,self.profile),'not-observed')
        self.assertEqual(tunnels.ipsec_peer_state(self.parent.replace('ESTABLISHED','CONNECTING')+self.child,self.profile),'not-observed')
        self.assertEqual(tunnels.ipsec_peer_state(self.parent+self.child.replace('INSTALLED','REKEYING'),self.profile),'ike-only')
    def test_both_parent_identities_required(self):
        local = self.parent.splitlines(keepends=True)[1]
        remote = self.parent.splitlines(keepends=True)[2]
        for parent in (self.parent.replace(local, ''),
                       self.parent.replace("'172.18.2.1'", "'172.18.2.3'"),
                       self.parent + local, self.parent + remote):
            with self.subTest(parent=parent):
                self.assertEqual(tunnels.ipsec_peer_state(parent+self.child,self.profile),
                                 'not-observed')

    def test_other_sa_never_counts(self):
        unrelated=self.parent.replace('peer:','other:')+self.child
        self.assertEqual(tunnels.ipsec_peer_state(self.parent+unrelated,self.profile),'ike-only')
        self.assertEqual(tunnels.ipsec_peer_state('unrecognized output',self.profile),'unavailable')
        self.assertEqual(tunnels.ipsec_peer_state('x'*65537,self.profile),'unavailable')
    def test_local_counters_and_failure(self):
        from unittest.mock import patch
        import subprocess
        with patch.object(tunnels.Path,'read_text',side_effect=['123\n','456\n']), \
             patch.object(tunnels.sp,'run',return_value=subprocess.CompletedProcess([],0,stdout=(self.parent+self.child).encode())):
            self.assertEqual(tunnels.live_status('ipsec',self.profile,True),
                             dict(peerState='established',rx=123,tx=456))
        with patch.object(tunnels.Path,'read_text',side_effect=['-1','bad']), \
             patch.object(tunnels.sp,'run',side_effect=subprocess.TimeoutExpired('swanctl',2)):
            self.assertEqual(tunnels.live_status('ipsec',self.profile,True),
                             dict(peerState='unavailable',rx=None,tx=None))
        with patch.object(tunnels.Path,'read_text',side_effect=['0','12','']), \
             patch.object(tunnels.sp,'run') as command:
            self.assertEqual(tunnels.live_status('openvpn',{},True),
                             dict(peerState='unavailable',rx=0,tx=12))
            self.assertFalse(command.called)
        with patch.object(tunnels.Path,'read_text') as read,patch.object(tunnels.sp,'run') as command:
            self.assertEqual(tunnels.live_status('ipsec',self.profile,False),
                             dict(peerState='stopped',rx=None,tx=None))
            self.assertFalse(read.called or command.called)

class IKEConfigStaging(unittest.TestCase):
    profile = dict(endpoint='198.51.100.10', address='172.18.2.1/30')

    def test_private_file_and_cleanup_on_success_or_failure(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import stat
        import subprocess

        secret = 'ab' * 32  # synthetic fixture only
        for failure in (None, subprocess.CalledProcessError(1, 'swanctl'),
                        subprocess.TimeoutExpired('swanctl', 10)):
            with self.subTest(failure=type(failure).__name__), TemporaryDirectory() as d:
                legacy = Path(d) / 'peer.conf'
                legacy.write_text('unrelated fixture')
                staged = []
                def inspect(*args):
                    self.assertEqual(args[:3], ('swanctl', '--load-all', '--file'))
                    path = Path(args[3])
                    self.assertEqual(path.parent, Path(d))
                    self.assertNotEqual(path, legacy)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    self.assertIn('secret = 0x' + secret, path.read_text())
                    self.assertNotIn(secret, ' '.join(args))
                    staged.append(path)
                    if failure is not None:
                        raise failure
                with patch.object(tunnels, 'run', side_effect=inspect) as call:
                    if failure is None:
                        tunnels.load_ike_config(self.profile, '192.0.2.2', secret, d)
                    else:
                        with self.assertRaises(type(failure)):
                            tunnels.load_ike_config(self.profile, '192.0.2.2', secret, d)
                    call.assert_called_once()
                self.assertEqual(len(staged), 1)
                self.assertFalse(staged[0].exists())
                self.assertEqual(legacy.read_text(), 'unrelated fixture')
                self.assertEqual(list(Path(d).iterdir()), [legacy])

    def test_invalid_key_never_creates_config_or_loads_daemon(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as d, patch.object(tunnels, 'run') as command:
            with self.assertRaises(ValueError):
                tunnels.load_ike_config(self.profile, '192.0.2.2', 'invalid', d)
            self.assertFalse(command.called)
            self.assertEqual(list(Path(d).iterdir()), [])


class IKEKeyEnrollment(unittest.TestCase):
    def test_replace_uses_private_staging_and_preserves_unrelated_file(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import stat

        with TemporaryDirectory() as directory:
            key = Path(directory) / 'ike.hex'
            old = '11' * 32
            new = '22' * 32
            key.write_text(old)
            unrelated = key.with_suffix('.new')
            unrelated.write_text('unrelated fixture')
            original_replace = Path.replace
            def inspect(staged, destination):
                self.assertEqual(staged.parent, key.parent)
                self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
                self.assertEqual(key.read_text(), old)
                self.assertEqual(staged.read_text(), new)
                return original_replace(staged, destination)
            with patch.object(Path, 'replace', inspect):
                tunnels.store_ike_key(key, new)
            self.assertEqual(key.read_text(), new)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            self.assertEqual(unrelated.read_text(), 'unrelated fixture')
            self.assertEqual(set(key.parent.iterdir()), {key, unrelated})

    def test_failures_preserve_existing_key_and_remove_staging(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as directory:
            key = Path(directory) / 'ike.hex'
            old = '11' * 32
            key.write_text(old)
            for target, method in ((tunnels.os, 'fsync'), (Path, 'replace')):
                with self.subTest(method=method):
                    with patch.object(target, method, side_effect=OSError('fixture failure')):
                        with self.assertRaises(OSError):
                            tunnels.store_ike_key(key, '22' * 32)
                    self.assertEqual(key.read_text(), old)
                    self.assertEqual(list(key.parent.iterdir()), [key])
            with self.assertRaises(ValueError):
                tunnels.store_ike_key(key, 'invalid')
            self.assertEqual(key.read_text(), old)
            self.assertEqual(list(key.parent.iterdir()), [key])

class IKEKeyRead(unittest.TestCase):
    def test_bounded_regular_file_and_exact_encoding(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            key = Path(directory) / 'ike.hex'
            valid = b'aB' * 32
            key.write_bytes(valid)
            self.assertEqual(tunnels.read_ike_key(key), valid.decode('ascii'))
            for data in (b'', b'a' * 63, b'a' * 65, b'a' * 100000,
                         bytes([255]) * 64, b'a' * 64 + b'\n'):
                with self.subTest(length=len(data)):
                    key.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, 'Invalid IKE credential'):
                        tunnels.read_ike_key(key)

    def test_missing_symlink_fifo_and_directory_rejected(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import os

        with TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'ike.hex'
            target = root / 'other'
            target.write_bytes(b'a' * 64)
            with self.assertRaisesRegex(ValueError, 'Set IKE key'):
                tunnels.read_ike_key(key)
            key.symlink_to(target)
            with self.assertRaisesRegex(ValueError, 'Cannot read IKE credential'):
                tunnels.read_ike_key(key)
            key.unlink()
            os.mkfifo(key)
            with self.assertRaisesRegex(ValueError, 'Invalid IKE credential file'):
                tunnels.read_ike_key(key)
            key.unlink()
            key.mkdir()
            with self.assertRaisesRegex(ValueError, 'Invalid IKE credential file'):
                tunnels.read_ike_key(key)


class TunnelStartup(unittest.TestCase):
    def test_all_credentials_checked_before_mutations(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        profile=Profiles()
        profile.setUp()
        with TemporaryDirectory() as directory:
            root=Path(directory)
            key,cert,psk=(root/name for name in ('key','cert','ike'))
            key.touch()
            cert.touch()
            with patch.multiple(tunnels,KEY=key,CERT=cert,PSK=psk), \
                 patch.object(tunnels.sp,'Popen') as process, \
                 patch.object(tunnels,'run') as command, \
                 patch.object(tunnels,'load_ike_config') as load, \
                 patch.object(tunnels,'PROCS',{}) as processes:
                for value in (None,'invalid'):
                    if value is not None:
                        psk.write_text(value)
                    with self.assertRaises(ValueError):
                        tunnels.start(profile.c)
                    self.assertFalse(process.called or command.called or load.called)
                    self.assertEqual(processes,{})
                psk.write_text('ab'*32)
                cert.unlink()
                with self.assertRaises(ValueError):
                    tunnels.start(profile.c)
                self.assertFalse(process.called or command.called or load.called)

    def test_readiness_requires_socket_and_live_child(self):
        from unittest.mock import Mock, patch

        child=Mock()
        sock=Mock()
        child.poll.return_value=None
        sock.is_socket.side_effect=[False,True]
        with patch.object(tunnels.time,'sleep') as sleep, patch.object(tunnels,'ike_listener',return_value=True):
            tunnels.wait_ike_ready(child,sock,attempts=2)
            sleep.assert_called_once_with(.05)

        child.poll.return_value=1
        sock.reset_mock()
        sock.is_socket.side_effect=None
        sock.is_socket.return_value=True
        with self.assertRaisesRegex(ValueError,'exited'):
            tunnels.wait_ike_ready(child,sock,attempts=2)
        sock.is_socket.assert_not_called()

        child.poll.return_value=None
        sock.is_socket.return_value=False
        with patch.object(tunnels.time,'sleep') as sleep:
            with self.assertRaisesRegex(ValueError,'did not become ready'):
                tunnels.wait_ike_ready(child,sock,attempts=3)
            self.assertEqual(sleep.call_count,3)

    def test_live_vici_listener_and_stale_inode(self):
        import os, socket, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'charon.vici'
            self.assertFalse(tunnels.ike_listener(path, os.getpid()))
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(path))
                self.assertFalse(tunnels.ike_listener(path, os.getpid()))
                listener.listen(4)
                self.assertFalse(tunnels.ike_listener(path, os.getpid()+1))
                self.assertTrue(tunnels.ike_listener(path, os.getpid()))
            self.assertTrue(path.is_socket())
            self.assertFalse(tunnels.ike_listener(path, os.getpid()))

    def test_vici_replacement_requires_new_process(self):
        import subprocess, sys, tempfile
        from pathlib import Path
        script = """import socket,sys,time
listener = socket.socket(socket.AF_UNIX)
listener.bind(sys.argv[1])
listener.listen(8)
print('ready', flush=True)
time.sleep(15)
"""
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'charon.vici'
            def launch():
                child = subprocess.Popen([sys.executable, '-c', script, str(path)],
                                         stdout=subprocess.PIPE)
                self.addCleanup(child.stdout.close)
                self.addCleanup(child.wait, timeout=5)
                self.addCleanup(child.kill)
                self.assertEqual(child.stdout.readline().rstrip(), b'ready')
                return child

            old = launch()
            tunnels.wait_ike_ready(old, path, attempts=2)
            path.unlink()
            current = launch()
            # The old daemon is alive but the same pathname now leads to its successor.
            with self.assertRaisesRegex(ValueError, 'did not become ready'):
                tunnels.wait_ike_ready(old, path, attempts=2)
            tunnels.wait_ike_ready(current, path, attempts=2)
            current.terminate()
            current.wait(timeout=5)
            with self.assertRaisesRegex(ValueError, 'exited before readiness'):
                tunnels.wait_ike_ready(current, path, attempts=2)


class OpenVPNCredentialPreflight(unittest.TestCase):
    def test_real_openssl_keypair_and_malformed_credentials(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            root = Path(directory)
            key, cert = root / 'key.pem', root / 'cert.pem'
            other, other_cert = root / 'other.pem', root / 'other-cert.pem'
            for k, c in ((key, cert), (other, other_cert)):
                tunnels.run('openssl', 'req', '-new', '-x509', '-newkey', 'ec',
                            '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
                            '-subj', '/CN=isolated-fixture', '-days', '1',
                            '-keyout', str(k), '-out', str(c))
            tunnels.check_openvpn_credentials(key, cert)
            with self.assertRaisesRegex(ValueError, 'do not match'):
                tunnels.check_openvpn_credentials(other, cert)
            other.write_text('invalid fixture')
            with self.assertRaisesRegex(ValueError, 'Cannot validate'):
                tunnels.check_openvpn_credentials(other, cert)
            other.unlink()
            other.symlink_to(key)
            with self.assertRaisesRegex(ValueError, 'Create OpenVPN certificate'):
                tunnels.check_openvpn_credentials(other, cert)
            cert.write_text('invalid certificate fixture')
            with self.assertRaisesRegex(ValueError, 'Cannot validate'):
                tunnels.check_openvpn_credentials(key, cert)

    def test_failed_expiry_preflight_never_starts_tunnel(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import subprocess

        profile = Profiles()
        profile.setUp()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            key, cert, psk = (root / name for name in ('key', 'cert', 'ike'))
            key.touch()
            cert.touch()
            psk.write_text('ab' * 32)
            public = subprocess.CompletedProcess([], 0, stdout=b'fixture-public')
            failure = subprocess.CalledProcessError(1, ['openssl'],
                                                     stderr=b'fixture-diagnostic')
            with patch.multiple(tunnels, KEY=key, CERT=cert, PSK=psk), \
                 patch.object(tunnels, 'PROCS', {}) as processes, \
                 patch.object(tunnels.sp, 'Popen') as process, \
                 patch.object(tunnels, 'run', side_effect=[public, public, failure]) as command:
                with self.assertRaisesRegex(ValueError, 'Cannot validate') as error:
                    tunnels.start(profile.c)
                self.assertNotIn('fixture-diagnostic', str(error.exception))
                self.assertEqual(command.call_count, 3)
                self.assertTrue(all(c.args[0] == 'openssl' for c in command.call_args_list))
                self.assertFalse(process.called)
                self.assertEqual(processes, {})
