"""Loopback-only TLS tests using disposable keys and a private, uninstalled test CA."""
import asyncio
import json
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from lab_support import Account, save
from pr0tect.certificates import LabTLS, _issue, lab_name, probe_upstream
from pr0tect.profile import Invalid
from pr0tect.report import render
from pr0tect.store import utcnow

SAMPLE = (Path(__file__).resolve().parents[1] / 'examples/atlas.json').read_bytes()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(4)
            with self.server.context.wrap_socket(self.request, server_side=True) as client:
                while data := client.recv(256):
                    client.sendall(data)
        except OSError:
            pass


@contextmanager
def fixture(context):
    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo) as server:
        server.context = context
        thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.02))
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


class CertificateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / 'tenant'
        account = Account(self.state)
        connection = account.open()
        self.inventory = connection.__enter__()
        self.addCleanup(connection.__exit__, None, None, None)
        save(self.inventory, SAMPLE)
        self.tls = LabTLS(self.state, self.inventory, 'portal')
        self.first = self.tls.refresh()
        self.client = ssl.create_default_context(cafile=self.tls.public_root)

    def connect(self, address):
        return self.client.wrap_socket(socket.create_connection(address, timeout=3),
                                       server_hostname=self.tls.hostname)

    def test_live_rotation_and_failed_replacement(self):
        with fixture(self.tls.context) as address, self.connect(address) as existing:
            old = existing.getpeercert(binary_form=True)
            existing.sendall(b'before')
            self.assertEqual(existing.recv(64), b'before')
            second = self.tls.refresh(rotate=True)
            self.assertNotEqual(self.first['sha256'], second['sha256'])
            with self.connect(address) as peer:
                current = peer.getpeercert(binary_form=True)
                self.assertNotEqual(old, current)
            disk = self.tls.live.read_bytes()
            with patch('pr0tect.certificates._issue', return_value=b'invalid replacement'):
                with self.assertRaises(Invalid):
                    self.tls.refresh(rotate=True)
            self.assertEqual(disk, self.tls.live.read_bytes())
            with self.connect(address) as peer:
                self.assertEqual(current, peer.getpeercert(binary_form=True))
            existing.sendall(b'after')
            self.assertEqual(existing.recv(64), b'after')
        self.assertEqual(self.inventory.events('portal')['events'][0]['kind'],
                         'certificate_renewal_failed')
        restarted = LabTLS(self.state, self.inventory, 'portal')
        self.assertEqual(restarted.refresh()['sha256'], second['sha256'])

    def test_scheduled_renewal_and_alert(self):
        async def exercise():
            task = asyncio.create_task(self.tls.watch(interval=.01))
            try:
                for _ in range(100):
                    await asyncio.sleep(.01)
                    if self.tls.status()['sha256'] != self.first['sha256']:
                        return
                self.fail('No renewal')
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

        with patch('pr0tect.certificates.utcnow', return_value=utcnow() + timedelta(days=24)):
            asyncio.run(exercise())
        kinds = [x['kind'] for x in self.inventory.events('portal')['events']]
        self.assertIn('certificate_expiring', kinds)
        self.assertEqual(kinds.count('certificate_issued'), 2)

    def test_wrong_name_and_untrusted_issuer_do_not_replace(self):
        now = utcnow()
        issuer = self.tls._issuer(now)
        wrong = _issue(now, 'wrong', issuer=issuer, hostname='wrong.example')
        alien = _issue(now, 'alien root')
        for bad in (wrong, alien):
            with patch('pr0tect.certificates._issue', return_value=bad), self.assertRaises(Invalid):
                self.tls.refresh(rotate=True)
            self.assertEqual(self.tls.status(), self.first)
        for host in ('example.com', '127.0.0.1', 'example.test.invalid'):
            with self.assertRaises(Invalid):
                lab_name(host)

    def test_private_keys_excluded_from_outputs(self):
        public = self.tls.public_root.read_text()
        snapshot = self.inventory.snapshot()
        outputs = [self.first, self.inventory.events('portal'), snapshot, self.inventory.history('portal')]
        self.assertNotIn('PRIVATE KEY', public + render(snapshot) + json.dumps(outputs))
        for path in self.tls.folder.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn(b'PRIVATE KEY', self.tls.live.read_bytes())

    def test_upstream_hostname_verification_and_mismatch_alert(self):
        # Serve the same certificate for either name so the client performs the identity check.
        with fixture(self.tls.active[1]) as (_, port):
            data = json.loads(SAMPLE)
            data['upstream'] = f'https://{self.tls.hostname}:{port}'
            save(self.inventory, json.dumps(data).encode(), 1)
            valid = probe_upstream(self.inventory, 'portal', self.tls.public_root)
            self.assertEqual(valid['identity'], self.tls.hostname)
            data['upstream'] = f'https://other.example:{port}'
            save(self.inventory, json.dumps(data).encode(), 2)
            with self.assertRaises(Invalid):
                probe_upstream(self.inventory, 'portal', self.tls.public_root)
        self.assertEqual(self.inventory.events('portal')['events'][0]['kind'],
                         'upstream_identity_mismatch')

    def test_any_protocol_public_inventory_replacement_and_expiration(self):
        from pr0tect.identity import assets, track
        from pr0tect.certificates import PEM
        from cryptography.hazmat.primitives.serialization import Encoding
        leaf = self.state / 'public.crt'
        leaf.write_bytes(self.tls.active[0].public_bytes(PEM))
        records = [('smtp', 25, 'server'), ('rdp', 3389, 'server'), ('ipsec', None, 'client'),
                   ('ldap', 636, 'server'), ('signing', None, 'signing')]
        for label, port, purpose in records:
            entry = track(self.inventory, 'portal', label, label, purpose, leaf, port=port)
            self.assertEqual(entry['sha256'], self.first['sha256'])
        self.tls.refresh(rotate=True)
        leaf.write_bytes(self.tls.active[0].public_bytes(Encoding.DER))
        newer = track(self.inventory, 'portal', 'rdp', 'rdp', 'server', leaf, port=3389)
        self.assertEqual(newer['previous'], self.first['sha256'])
        again = track(self.inventory, 'portal', 'rdp', 'rdp', 'server', leaf, port=3389)
        self.assertEqual(again['previous'], self.first['sha256'])
        row = next(c for c in assets(self.inventory) if c['label'] == 'rdp')
        self.assertEqual((row['deployment'], row['verification']), ('unknown', 'unknown'))
        from pr0tect.report import render
        report = render(dict(self.inventory.snapshot(), certificates=assets(self.inventory)))
        self.assertIn(newer['sha256'], report)
        self.assertIn('ipsec', report)
        self.assertNotIn('PRIVATE KEY', report)
        self.assertNotEqual(newer['previous'], newer['sha256'])
        with patch('pr0tect.registry.utcnow', return_value=utcnow() + timedelta(days=24)):
            self.assertEqual({i['status'] for i in assets(self.inventory, 'portal')}, {'critical'})
        with patch('pr0tect.registry.utcnow', return_value=utcnow() + timedelta(days=31)):
            self.assertEqual({i['status'] for i in assets(self.inventory, 'portal')}, {'expired'})
        self.assertEqual(len(assets(self.inventory, 'portal')), len(records))
        self.assertEqual({row['service'] for row in assets(self.inventory)}, {'portal'})
        with self.assertRaises(Invalid):
            track(self.inventory, 'portal', 'key', 'smtp', 'client', self.tls.live)
        self.assertNotIn('PRIVATE KEY', json.dumps(self.inventory.events('portal')))

    def test_external_chain_reload_and_invalid_candidates(self):
        from pr0tect.identity import ManagedTLS
        chain, key = self.state / 'chain.pem', self.state / 'managed.key'
        key.touch(mode=0o600)
        source = ManagedTLS(self.state, self.inventory, 'portal', chain, key, self.tls.public_root)

        def write(pem):
            a, b = pem.split(b'-----BEGIN PRIVATE KEY-----')
            chain.write_bytes(a)
            key.write_bytes(b'-----BEGIN PRIVATE KEY-----' + b)

        write(self.tls.live.read_bytes())
        self.assertEqual(source.refresh()['sha256'], self.first['sha256'])
        with fixture(source.context) as address, self.connect(address) as established:
            old = established.getpeercert(binary_form=True)
            original_key = key.read_bytes()
            issuer = self.tls._issuer(utcnow())
            replacement = _issue(utcnow(), 'new', issuer=issuer, hostname=self.tls.hostname)
            write(_issue(utcnow(), 'wrong-name', issuer=issuer, hostname='other.example'))
            with self.assertRaises(Invalid):
                source.refresh()
            write(replacement)
            key.chmod(0o644)
            with self.assertRaises(Invalid):
                source.refresh()
            key.chmod(0o600)
            key.write_bytes(original_key)
            with self.assertRaises(Invalid):
                source.refresh()
            with self.connect(address) as still_old:
                self.assertEqual(old, still_old.getpeercert(binary_form=True))
            write(replacement)
            self.assertNotEqual(source.refresh()['sha256'], self.first['sha256'])
            with self.connect(address) as rotated:
                self.assertNotEqual(old, rotated.getpeercert(binary_form=True))
            established.sendall(b'unchanged')
            self.assertEqual(established.recv(32), b'unchanged')
        self.assertNotIn('PRIVATE KEY', json.dumps(self.inventory.events('portal')))
