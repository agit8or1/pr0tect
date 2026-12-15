"""Disposable media and guest verification checks. These do not boot hypervisors."""
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import appliance_config as media
import appliance_check as guest


class Appliances(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = self.tmp/'operator.pub'
        self.key.write_bytes(b'ssh-ed25519 '+base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 '+os.urandom(32))+b' confidential-comment')

    def config(self, raw):
        self.assertTrue(raw.startswith(b'#cloud-config\n'))
        self.assertNotIn(b'confidential-comment', raw)
        self.assertNotIn(b'#setup=', raw)
        return json.loads(raw.split(b'\n',1)[1])

    def test_guest_pins(self):
        for platform, family in media.PLATFORMS.items():
            doc = self.config(media.generate(platform,self.key).encode())
            self.assertFalse(doc['ssh_pwauth'])
            self.assertTrue(doc['disable_root'])
            self.assertEqual(doc['ssh_authorized_keys'],[media.public_key(self.key)])
            files = {x['path']:base64.b64decode(x['content']) for x in doc['write_files']}
            self.assertEqual(files[media.CHECK],Path(guest.__file__).read_bytes())
            self.assertEqual(json.loads(files[media.PIN])['family'],family)
            shell = doc['runcmd'][0][2]
            self.assertIn('= '+family, shell)
            subprocess.run(['bash','-n'],input=shell,text=True,check=True)

    def test_reject_invalid_keys(self):
        for raw in [b'',b'private key',b'ssh-ed25519 !!!!',b'ssh-ed25519 AAAA',self.key.read_bytes()+b'\nother']:
            self.key.write_bytes(raw)
            with self.assertRaises(ValueError):
                media.public_key(self.key)

    @unittest.skipUnless(importlib.util.find_spec('pycdlib'),'Optional provisioning media dependency')
    def test_read_iso_both_namespaces(self):
        import pycdlib
        ids=set()
        for platform in media.PLATFORMS:
            output = self.tmp/(platform+'.iso')
            checksum = media.seed(platform,self.key,output)
            self.assertEqual(guest.digest(output),checksum)
            self.assertEqual(output.stat().st_mode & 0o777,0o600)
            image = pycdlib.PyCdlib()
            image.open(str(output))
            try:
                self.assertEqual(image.pvd.volume_identifier.strip(),b'CIDATA')
                for namespace in ['rr_path','joliet_path']:
                    for name in ['user-data','meta-data']:
                        out = io.BytesIO()
                        image.get_file_from_iso_fp(out,**{namespace:'/'+name})
                        if name == 'user-data':
                            self.assertEqual(out.getvalue(),media.generate(platform,self.key).encode())
                        else:
                            ids.add(json.loads(out.getvalue())['instance-id'])
            finally:
                image.close()
            with self.assertRaises(FileExistsError):
                media.seed(platform,self.key,output)
            self.assertEqual(guest.digest(output),checksum)
        self.assertEqual(len(ids),3)

    def test_inactive_restore(self):
        folder = self.tmp/'listeners'
        folder.mkdir(mode=0o700)
        proc = self.tmp/'net'
        proc.mkdir()
        for name in ['tcp','udp']:
            (proc/name).write_text('header\n')
        path = folder/'private.json'
        doc = dict(config=dict(port=8443,name='private'),enabled=False)
        path.write_text(json.dumps(doc))
        path.chmod(0o600)
        guest.listener_state(folder,1,proc)
        with self.assertRaises(ValueError):
            guest.listener_state(folder,0,proc)
        for name in ['tcp','udp','tcp6','udp6']:
            (proc/name).write_text('header\n0: 00000000:20FB 00000000:0000 0A\n')
            with self.assertRaises(ValueError):
                guest.listener_state(folder,1,proc)
            (proc/name).write_text('header\n')
        path.write_text(json.dumps(dict(doc,enabled=True)))
        with self.assertRaises(ValueError):
            guest.listener_state(folder,1,proc)

    def test_package_check(self):
        root = self.tmp/'.local/share/pr0tect-demo'
        release = root/'fresh'
        app = release/'app'
        app.mkdir(parents=True)
        (release/'run').touch()
        (root/'start').symlink_to(release/'run')
        (app/'sample').write_text('test')
        checksum = hashlib.sha256(('sample\0'+guest.digest(app/'sample')+'\n').encode()).hexdigest()
        pin = dict(revision='a'*40,package_sha256=checksum)
        (release/'build.json').write_text(json.dumps(pin))
        guest.package(self.tmp,pin)
        (app/'sample').write_text('changed')
        with self.assertRaises(ValueError):
            guest.package(self.tmp,pin)

    def test_reboot_requires_different_boot(self):
        with patch.object(guest.pwd,'getpwnam') as user, patch.object(guest,'command',return_value='kvm'), \
                patch.object(guest,'digest',return_value='same'):
            user.return_value.pw_uid = os.geteuid()
            with self.assertRaisesRegex(ValueError,'not rebooted'):
                guest.inspect(dict(family='kvm',first_boot='same'),'reboot',0)

    def test_anonymous_api_must_refuse(self):
        with patch.object(guest.ssl,'create_default_context'), patch.object(guest.http.client,'HTTPSConnection') as http:
            reply = http.return_value.getresponse.return_value
            reply.getheader.return_value = 'version'
            reply.status = 200
            with self.assertRaisesRegex(ValueError,'API'):
                guest.https('localhost','unused','version')
            self.assertEqual(http.return_value.close.call_count,3)

    def test_transfer_comparison(self):
        folder = self.tmp/'listeners'
        folder.mkdir(mode=0o700)
        proc = self.tmp/'net'
        proc.mkdir()
        for name in ('tcp', 'udp'):
            (proc/name).write_text('header\n')
        path = folder/'web.json'
        doc = dict(config=dict(port=8443, name='web', allow='192.0.2.1'), enabled=True)
        path.write_text(json.dumps(doc))
        path.chmod(0o600)
        key = os.urandom(32)
        tag = guest.listener_state(folder, 1, proc, source=True, key=key)
        with self.assertRaises(ValueError):
            guest.listener_state(folder, 1, proc, key=key)
        doc['enabled'] = False
        path.write_text(json.dumps(doc, sort_keys=True))
        self.assertEqual(tag, guest.listener_state(folder, 1, proc, key=key))
        self.assertNotEqual(tag, guest.listener_state(folder, 1, proc, key=os.urandom(32)))
        doc['config']['allow'] = '192.0.2.2'
        path.write_text(json.dumps(doc))
        self.assertNotEqual(tag, guest.listener_state(folder, 1, proc, key=key))
        path.write_text('{"enabled":true,' + json.dumps(doc)[1:])
        with self.assertRaises(ValueError):
            guest.listener_state(folder, 1, proc, key=key)

    def test_console_transfer(self):
        with patch.object(guest.pwd,'getpwnam') as user, patch.object(guest,'command',return_value='inactive') as state, \
                patch.object(guest.sys.stdin,'isatty',return_value=True), patch.object(guest.getpass,'getpass') as ask, \
                patch.object(guest,'listener_state', return_value='b'*64):
            user.return_value.pw_uid = os.geteuid()
            ask.side_effect = ['a'*64, 'a'*64, 'b'*64, 'a'*64, 'c'*64]
            self.assertEqual(guest.compare('source',1)['source_tag'], 'b'*64)
            self.assertTrue(guest.compare('compare',1)['definitions_match'])
            with self.assertRaises(ValueError):
                guest.compare('compare',1)
            state.return_value = 'active'
            with self.assertRaises(ValueError):
                guest.compare('source',1)
