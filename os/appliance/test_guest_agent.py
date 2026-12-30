"""Offline guest RPC tests: finite allowlist, bounded framing, no privileged RPCs."""
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch
import guest_agent as g

class GuestAgentTests(unittest.TestCase):
    def call(self,name,args=None):
        return json.loads(g.response(json.dumps({'execute':name,'arguments':args or {}}).encode(),21).lstrip(b'\xff'))

    def test_isolated_entrypoint(self):
        # Production launches this as python -IB rather than importing it.
        # The host has no appliance channel, so it must exit cleanly.
        subprocess.run([sys.executable,'-IB',str(Path(g.__file__).resolve())],
                       check=True,timeout=5,capture_output=True)

    def test_discovery_and_deny(self):
        self.assertEqual(self.call('guest-ping'),{'return':{}})
        self.assertEqual(self.call('guest-sync',{'id':44}),{'return':44})
        self.assertEqual(self.call('guest-info')['return']['version'],'pr0tect-21')
        self.assertEqual(self.call('guest-get-osinfo')['return']['id'],'pr0tect')
        for name in ['guest-exec','guest-file-open','guest-file-write','guest-set-user-password','guest-shutdown','guest-fsfreeze-freeze','guest-set-time']:
            self.assertEqual(self.call(name)['error']['class'],'CommandNotFound')
        self.assertIn('error',self.call('guest-sync',{'id':True}))
        self.assertIn('error',self.call('guest-ping',{'shell':'no'}))

    def test_stream_resync(self):
        s=g.Stream()
        self.assertEqual(list(s.feed(b'x'*(g.LIMIT+2),21)),[])
        response=list(s.feed(b'\n\xff{"execute":"guest-sync-delimited","arguments":{"id":17}}\n',21))
        self.assertEqual(response,[b'\xff{"return":17}\n'])
        self.assertEqual(list(s.feed(b'{"execute":"guest-',21)),[])
        self.assertEqual(list(s.feed(b'ping"}\n',21)),[b'{"return":{}}\n'])

    def test_interface_and_virtualization(self):
        raw=b'[{"ifname":"eth0","address":"52:54:00:00:00:01","addr_info":[{"family":"inet","local":"192.0.2.3","prefixlen":24}]}]'
        with patch('guest_agent.subprocess.check_output',return_value=raw):
            info=self.call('guest-network-get-interfaces')['return']
            self.assertEqual(info[0]['ip-addresses'][0]['ip-address'],'192.0.2.3')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'sys_vendor').write_text('QEMU');(root/'product_name').write_text('Virtual Machine')
            self.assertEqual(g.dmi(root)['platform'],'QEMU/KVM')
            self.assertIsNone(g.channel(root,root))
            port=root/'vport1p0';port.mkdir();(port/'name').write_text(g.PORT_NAME)
            # An ordinary file or symlink is not a valid virtio char device.
            self.assertIsNone(g.channel(root,root/'dev'))

if __name__=='__main__': unittest.main()
