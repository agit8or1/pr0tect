"""Disposable inventory, access and TLS lifecycle acceptance on a Linux loopback pool."""
import asyncio
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import secrets
import socket
import ssl
import stat
import tempfile
import unittest

from capacity_lab import Client, origin
from lab_support import Account, save
from pr0tect.access import Login
from pr0tect.certificates import LabTLS, _issue, _read
from pr0tect.lab import HOST, ORIGIN, ROOT, profile
from pr0tect.pool import Pool
from pr0tect.profile import Invalid
from pr0tect.report import render
from pr0tect.store import open_inventory, stamp, utcnow

POLICY = (ROOT/'examples/portal-policy.json').read_bytes()


def listeners():
    # Inspect only the disposable supervisor's own file descriptors.
    sockets = set()
    for fd in Path('/proc/self/fd').iterdir():
        try:
            if not stat.S_ISSOCK(fd.stat().st_mode):
                continue
            with socket.fromfd(int(fd.name), socket.AF_INET, socket.SOCK_STREAM) as sock:
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                    sockets.add(sock.getsockname())
        except OSError:
            continue
    return sockets


class InventoryAcceptance(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root/'atlas'
        self.account = Account(self.state)

    def test_separate_workspaces(self):
        harbor = Account(self.root/'harbor', 'harbor')
        with self.account.credentials() as login:
            for invalid in (replace(login, code=''), replace(login, tenant='')):
                with self.assertRaises(Invalid), open_inventory(self.state, invalid):
                    self.fail('Missing scope or second factor accepted')
            with open_inventory(self.state, login):
                pass
            with self.assertRaises(Invalid), open_inventory(self.state, login):
                self.fail('Accepted a consumed authentication code')
        with self.account.open() as a, harbor.open() as b:
            draft = save(a, b'{"service":"portal","tenant":"atlas"}')
            self.assertIn('owner', draft['review']['missing'])
            record = json.loads(profile(HOST, 8443))
            record['listeners'][1].update(via='direct', check='Owner compared the private route table')
            item = record['observations'][0]
            record['observations'].append(dict(item, source='config', build='other',
                                               observed_at=stamp(utcnow()-timedelta(days=8))))
            saved = save(a, json.dumps(record).encode(), 1)
            self.assertEqual(saved['review']['bypass'], 'direct')
            for text in ('older than', 'conflicting'):
                self.assertTrue(any(text in issue for issue in saved['review']['issues']))
            record['observations'][-1].update(build=item['build'], observed_at=item['observed_at'])
            record['listeners'][1].update(via='gateway', check='Owner verified private gateway route')
            fixed = save(a, json.dumps(record).encode(), 2)
            self.assertEqual(fixed['review'], dict(missing=[], bypass='none reported', issues=[]))
            self.assertEqual(fixed['profile']['mode'], 'monitor')
            self.assertEqual([x['scope'] for x in fixed['profile']['listeners']], ['public','private'])
            for key in ('owner','hostname','upstream','product','version_source','reviewed_on','observations'):
                self.assertEqual(fixed['profile'][key], record[key])
            initial = a.save_policy(POLICY, 0, 'Initial application policy')
            change = POLICY.replace(b'8192', b'4096')
            a.save_policy(change, 1, 'Updated publish budget')
            with self.assertRaises(Invalid):
                a.save_policy(POLICY, 1, 'Outdated revision')
            viewer = Login('atlas','reader',secrets.token_hex(20))
            a.add_viewer(viewer)
            with open_inventory(self.state, viewer) as reader:
                self.assertEqual(reader.show('portal',1,policy=True), initial)
                self.assertEqual(reader.show('portal',policy=True)['revision'], 2)
                for body in (POLICY, POLICY.replace(b'monitor', b'enforce')):
                    with self.assertRaisesRegex(Invalid, 'permissions'):
                        reader.save_policy(body, 2, 'Forbidden change')
                with self.assertRaises(Invalid):
                    reader.queue_review('portal')
            other = json.dumps(dict(record, tenant='harbor', owner='Harbor-only owner')).encode()
            save(b, other)
            with self.assertRaises(Invalid):
                save(a, other, 3)
            with self.assertRaises(Invalid), open_inventory(harbor.path, viewer):
                self.fail('Cross-tenant operator accepted')
            job = a.queue_review('portal')['job']
            signed = a.run_review('portal', job)
            self.assertFalse(b.events('portal')['events'])
            for scope, key in [('portal', job), ('', job)]:
                with self.assertRaises(Invalid):
                    b.review_result(scope, key)
            # Replace the other database's cached result with a valid foreign
            # result. Its signature must be rejected by the independent key.
            second = b.queue_review('portal')['job']
            b.run_review('portal', second)
            with b._write():
                b._db.execute('UPDATE review_cache SET result=?, signature=? WHERE job=?',
                              (json.dumps(signed['result'],sort_keys=True),signed['signature'],second))
            with self.assertRaises(Invalid):
                b.review_result('portal',second)
            self.assertNotIn('Harbor-only owner', render(a.snapshot()))
            self.assertIn('Harbor-only owner', render(b.snapshot()))
        with self.account.open() as reopened:
            history = reopened.history('portal',policy=True)['history']
            self.assertEqual([(r['revision'],r['author'],r['reason'],r['previous']) for r in history],
                             [(2,'operator','Updated publish budget',1),(1,'operator','Initial application policy',None)])
            self.assertEqual(reopened.review_result('portal',job),signed)
        print('INVENTORY two workspaces, draft, routes, conflicting builds, MFA, viewer and signed reviews passed')

    async def test_renewal_on_live_pool(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        self.assertFalse(listeners())
        with self.account.open() as inv:
            save(inv,profile(ORIGIN,8443))
            issuer = LabTLS(self.state,inv,'origin')
            issuer.refresh()
            server = await asyncio.start_server(origin,'127.0.0.1',0,ssl=issuer.context)
            async with server:
                port = server.sockets[0].getsockname()[1]
                save(inv,profile(HOST,port))
                inv.save_policy(POLICY,0,'Monitor routes')
                pool = Pool(self.state,inv,'portal',issuer.public_root,2,session_requests=8)
                clients = []
                try:
                    report = await pool.start()
                    self.assertEqual(report['mode'],'monitor')
                    self.assertEqual(listeners(),{('127.0.0.1',port), ('127.0.0.1',pool.port)})
                    async def connect(fingerprint):
                        ctx = ssl.create_default_context(cafile=issuer.public_root)
                        ctx.set_alpn_protocols(['h2'])
                        client = await Client.connect(pool.port,ctx,'h2')
                        clients.append(client)
                        der = client.writer.get_extra_info('ssl_object').getpeercert(binary_form=True)
                        self.assertEqual(hashlib.sha256(der).hexdigest(),fingerprint)
                        await client.request('read')

                    await connect(report['sha256'])
                    tls = pool.gateway.tls
                    key = tls.folder/'issuer.pem'
                    held = tls.folder/'held'
                    key.rename(held)
                    try:
                        with self.assertRaises(Invalid):
                            pool.refresh_identity(rotate=True)
                        await connect(report['sha256'])
                    finally:
                        held.rename(key)
                    # Place a valid lab leaf with four days left on disk. Use the
                    # real renewal threshold without changing the running clock.
                    tls.live.write_bytes(_issue(utcnow()-timedelta(days=26), 'Expiring fixture',
                                               issuer=_read(key.read_bytes()), hostname=HOST))
                    renewed = pool.refresh_identity()
                    await pool.ready(10)
                    self.assertNotEqual(report['sha256'],renewed['sha256'])
                    await connect(renewed['sha256'])
                    await asyncio.gather(*(c.request('json') for c in clients))
                    self.assertEqual(pool.status()['recoveries'],0)
                finally:
                    for client in clients:
                        client.writer.close()
                    await pool.close()
                events = inv.events('portal')['events']
                kinds = [e['kind'] for e in events]
                self.assertEqual(kinds.count('certificate_issued'),2)
                self.assertIn('certificate_expiring',kinds)
                self.assertIn('certificate_renewal_failed',kinds)
                self.assertEqual(kinds.count('request'),6)
                exports = render(inv.snapshot()) + json.dumps([events,report,renewed])
                self.assertNotIn('PRIVATE KEY',exports)
                for path in (key,tls.live):
                    self.assertNotIn(next(x for x in path.read_text().split('PRIVATE KEY-----\n',1)[1].splitlines()
                                          if len(x)>40),exports)
        self.assertFalse(listeners())
        print('TLS two workers, issuer outage, expiry warning, renewal and six exchanges passed')


if __name__ == '__main__':
    unittest.main()
