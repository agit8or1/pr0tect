"""External renewal and rollback against real TLS clients and a disposable Linux gateway."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from capacity_lab import Client, origin
from lab_support import Account, save
from pr0tect.certificates import LabTLS
from pr0tect.identity import track, verify_server
from pr0tect.lab import HOST, ORIGIN, ROOT, profile
from pr0tect.pool import Pool
from pr0tect.profile import Invalid
from pr0tect.registry import assets
from pr0tect.report import render
from pr0tect.worker import WorkerTLS


def external_issuer(folder):
    """Create a root, two versions of one intermediate, and two distinct leaf keys."""
    def run(*args):
        subprocess.run(['openssl', *args], cwd=folder, stdin=subprocess.DEVNULL,
                       capture_output=True, check=True, timeout=15)

    (folder/'ca.ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\n'
                                'keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
    (folder/'server.ext').write_text('basicConstraints=critical,CA:FALSE\n'
                                    'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n'
                                    f'subjectAltName=DNS:{HOST}\n')
    run('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
        '-nodes','-subj','/CN=Fixture root','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign','-days','180','-keyout','root.key','-out','root.pem')
    for name, cn in (('issuer','Fixture intermediate'),('a',HOST),('b',HOST)):
        run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
            '-subj','/CN='+cn,'-keyout',name+'.key','-out',name+'.csr')
    for serial, name, days in [('10','issuer',90),('11','renewed',20),('20','a',5),('21','b',45)]:
        ca = 'root' if name in ('issuer','renewed') else 'issuer'
        req = 'issuer' if ca == 'root' else name
        run('x509','-req','-in',req+'.csr','-CA',ca+'.pem','-CAkey',ca+'.key',
            '-extfile','ca.ext' if ca == 'root' else 'server.ext','-set_serial',serial,
            '-days',str(days),'-out',name+'.pem')
    run('x509','-in','b.pem','-outform','DER','-out','b.der')


@unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('openssl'), 'Linux and OpenSSL')
class ExternalTLS(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.state = self.folder/'workspace'
        self.account = Account(self.state)
        session = self.account.open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__,None,None,None)
        external_issuer(self.folder)
        self.root = self.folder/'root.pem'
        self.chain = self.folder/'fullchain.pem'
        self.key = self.folder/'private.pem'
        self.key.touch(mode=0o600)

    def fingerprint(self, leaf):
        der = ssl.PEM_cert_to_DER_cert((self.folder/(leaf+'.pem')).read_text())
        return hashlib.sha256(der).hexdigest()

    def install(self, leaf, issuer='issuer'):
        self.chain.write_bytes((self.folder/(leaf+'.pem')).read_bytes() +
                               (self.folder/(issuer+'.pem')).read_bytes())
        self.key.write_bytes((self.folder/(leaf+'.key')).read_bytes())

    def test_cross_protocol_registry(self):
        save(self.inv,profile(HOST,8443))
        rows = [('smtp',587,'server'),('ldaps',636,'server'),('rdp',3389,'server'),
                ('ipsec',None,'client'),('signing',None,'signing')]
        for protocol,port,purpose in rows:
            track(self.inv,'portal',protocol,protocol,purpose,self.folder/'a.pem',port=port)
        for _ in range(2):
            track(self.inv,'portal','smtp','smtp','server',self.folder/'b.der',port=587)
        with self.account.open() as reopened, Account(self.folder/'other','harbor').open() as other:
            self.assertEqual(assets(other),[])
            entries = assets(reopened,'portal')
            self.assertEqual(len(entries),len(rows))
            self.assertEqual(sorted((x['protocol'],x['port'],x['purpose']) for x in entries),sorted(rows))
            self.assertEqual([e['status'] for e in entries], ['critical']*4+['current'])
            self.assertEqual(entries[-1]['sha256'],self.fingerprint('b'))
            self.assertEqual(entries[-1]['previous'],self.fingerprint('a'))
            for entry in entries:
                self.assertEqual(entry['service'],'portal')
                self.assertEqual(entry['issuer'],'CN=Fixture intermediate')
                self.assertEqual((entry['verification'],entry['deployment']),('unknown','unknown'))
            report = render(dict(reopened.snapshot(),certificates=entries))
            self.assertIn(self.fingerprint('b'),report)
            self.assertNotIn('PRIVATE KEY',report)
        print('REGISTRY five protocols and purposes, two workspaces, renewal history and unknown deployment passed')

    async def start(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        save(self.inv,profile(ORIGIN,8443))
        issuer = LabTLS(self.state,self.inv,'origin')
        issuer.refresh()
        server = await asyncio.start_server(origin,'127.0.0.1',0,ssl=issuer.context)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        save(self.inv,profile(HOST,server.sockets[0].getsockname()[1]))
        self.inv.save_policy((ROOT/'examples/portal-policy.json').read_bytes(),0,'Managed TLS test')
        self.install('a')
        self.pool = Pool(self.state,self.inv,'portal',issuer.public_root,2,session_requests=32,
                         identity=(self.chain,self.key,self.root),event_wal=True)
        self.addAsyncCleanup(self.pool.close)
        self.report = await self.pool.start()
        self.tls = self.pool.gateway.tls

    async def connect(self, leaf, proto='http/1.1'):
        ctx = ssl.create_default_context(cafile=self.root)
        ctx.set_alpn_protocols([proto])
        c = await Client.connect(self.pool.port,ctx,proto)
        self.addCleanup(c.writer.close)
        der = c.writer.get_extra_info('ssl_object').getpeercert(binary_form=True)
        self.assertEqual(hashlib.sha256(der).hexdigest(),self.fingerprint(leaf))
        await c.request('read')
        return c

    async def test_renewal_and_operator_rollback(self):
        await self.start()
        first = await self.connect('a')
        second = await self.connect('a','h2')
        self.pool.refresh_identity()
        self.assertEqual(self.pool.tls_revision,1)
        self.install('b')
        self.pool.refresh_identity()
        # Simulate a second file change before either child can acknowledge.
        self.key.write_bytes(b'incomplete')
        await self.pool.ready(10)
        both = [await self.connect('b',p) for p in ('http/1.1','h2')]
        with self.assertRaises(Invalid):
            self.pool.refresh_identity()
        self.assertEqual(self.pool.tls_revision,2)
        self.install('b','renewed')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        self.assertEqual([s.tls_revision for s in self.pool.slots],[3,3])
        await self.connect('b')
        # Operator restores a still-valid pair. The same verification is required.
        self.install('a')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        await self.connect('a','h2')
        await asyncio.gather(*(c.request('json') for c in [first,second,*both]))
        self.assertEqual(self.pool.status()['interrupted'],0)
        self.assertEqual(self.pool.status()['recoveries'],0)
        events = self.inv.events('portal')['events']
        loaded = [e['metadata'] for e in reversed(events) if e['kind']=='managed_certificate_loaded']
        self.assertEqual([e['sha256'] for e in loaded],[self.fingerprint(s) for s in 'abba'])
        self.assertEqual(loaded[-1]['previous'],self.fingerprint('b'))
        self.assertIn('managed_certificate_recovered',[e['kind'] for e in events])
        self.assertNotIn('PRIVATE KEY',json.dumps([events,self.pool.status(),self.report]))
        self.assertNotIn(str(self.key),repr(self.pool.config))
        print('RENEWAL A to B, issuer-only update, operator rollback, both protocols and surviving sessions passed')

    async def test_restart_with_incomplete_source(self):
        await self.start()
        self.install('b')
        self.key.write_bytes((self.folder/'a.key').read_bytes())
        with self.assertRaises(Invalid):
            self.pool.refresh_identity()
        previous = self.tls.snapshot
        for fd in previous.fds:
            with self.assertRaises(OSError):
                os.write(fd,b'changed')
        self.pool.slots[0].process.kill()
        for _ in range(500):
            if self.pool.status()['recoveries']:
                break
            await asyncio.sleep(.02)
        self.assertEqual(self.pool.status()['recoveries'],1)
        self.assertEqual(self.pool.status()['ready'],2)
        await self.connect('a')
        await self.connect('a','h2')
        self.assertEqual([s.accepted for s in self.pool.slots],[1,1])
        self.install('b')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        await self.connect('b')
        await self.pool.close()
        self.assertIsNone(self.tls.snapshot)
        print('RECOVERY replacement used verified A while B was incomplete, then switched to repaired B')

    async def test_earliest_chain_expiry_and_root_change(self):
        await self.start()
        self.install('b','renewed')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        until = self.tls.valid_until
        self.assertLess(until,self.tls.active[0].not_valid_after_utc)
        original = self.tls.snapshot
        roots = self.root.read_bytes()
        # Changing the trust file without changing the leaf must still be verified.
        self.root.write_bytes(b'broken')
        with self.assertRaises(Invalid):
            self.pool.refresh_identity()
        self.assertIs(self.tls.snapshot,original)
        self.root.write_bytes(roots + self.pool.ca)
        self.pool.refresh_identity()
        await self.pool.ready(10)
        self.assertEqual([s.tls_revision for s in self.pool.slots],[3,3])
        await self.connect('b','h2')
        worker = WorkerTLS(self.pool.config)
        worker.load(self.tls.snapshot.fds,self.fingerprint('b'),until.timestamp())
        for ctx in (self.tls.context,worker.active[1]):
            verify_server(ctx,HOST,roots)
            with patch('pr0tect.worker.utcnow',return_value=until), \
                    patch('pr0tect.certificates.utcnow',return_value=until):
                with self.assertRaises(ssl.SSLError):
                    verify_server(ctx,HOST,roots)

    async def test_invalid_chains_and_audit_failure_preserve_generation(self):
        await self.start()
        before = self.tls.snapshot
        self.install('b')
        for names in [('b',),('issuer','b'),('b','issuer','issuer'),('b','issuer','a')]:
            self.chain.write_bytes(b''.join((self.folder/(s+'.pem')).read_bytes() for s in names))
            with self.assertRaises(Invalid):
                self.pool.refresh_identity()
        self.install('b')
        with patch.object(self.inv,'_event',side_effect=sqlite3.OperationalError('fixture')):
            with self.assertRaises(Invalid):
                self.pool.refresh_identity()
        self.assertIs(self.tls.snapshot,before)
        self.assertEqual(self.pool.tls_revision,1)
        await self.connect('a')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        await self.connect('b')
        self.install('a')
        self.pool.refresh_identity()
        await self.pool.ready(10)
        restored = next(e for e in self.inv.events('portal')['events'] if e['kind']=='managed_certificate_loaded')
        self.assertTrue(restored['metadata']['restored_previous'])


if __name__ == '__main__':
    unittest.main()
