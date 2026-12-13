"""Dedicated loopback fixtures. All outbound reporting is mocked."""
import asyncio
from datetime import timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account
from pr0tect import reporting
from pr0tect.evidence import Evidence, encode
from pr0tect.honeypot import Honeypot
from pr0tect.lab import rehearsal, request
from pr0tect.profile import Invalid
from pr0tect.store import Inventory, digest, utcnow

COLLECTOR = 'https://reports.example/ingest'


class HoneypotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'lab'
        session = Account(self.state).open()
        self.inventory = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        fixture = rehearsal(self.state, self.inventory)
        self.gateway = await fixture.__aenter__()
        self.addAsyncCleanup(fixture.__aexit__, None, None, None)
        self.pot = Honeypot(self.inventory, 'portal', self.gateway.tls)
        self.log = self.pot.evidence
        self.addAsyncCleanup(self.pot.stop)

    async def hit(self):
        secret = 'PRIVATE-CONTENT'
        return await asyncio.to_thread(request, self.pot.port, self.gateway.tls.public_root,
                                       'POST', '/nested/' + secret + '?tag=' + secret,
                                       secret.encode(), {'Cookie': secret, 'User-Agent': secret,
                                                          'Authorization': secret})

    async def test_dormant_isolated_disposable_receiver(self):
        self.assertIsNone(self.pot.server)
        self.assertEqual(self.log.summary()['count'], 0)
        with patch('pr0tect.gateway.forward', side_effect=AssertionError('Unexpected forwarding')), \
                patch('pr0tect.reporting.deliver', side_effect=AssertionError('Unexpected reporting')):
            status = await self.pot.start()
            self.assertEqual(status['address'], '127.0.0.1')
            self.assertNotEqual(status['port'], self.gateway.port)
            self.assertFalse(status['reporting'])
            for _ in range(2):
                status, _, response = await self.hit()
                self.assertEqual((status, response), (404, b''))
            summary = self.log.summary()
            self.assertEqual((summary['count'], summary['sources']), (2, 1))
            self.assertEqual(summary['recent'][0]['path_class'], 'nested')
            self.assertEqual(summary['report']['methods'], {'POST': 2})
            self.assertNotIn('PRIVATE-CONTENT', json.dumps(self.inventory.events('portal')))
            self.assertNotIn('127.0.0.1', json.dumps(self.log.export()))
            await self.pot.stop()
        self.assertIsNone(self.pot.server)
        self.assertEqual((await asyncio.to_thread(request, self.gateway.port, self.gateway.tls.public_root,
                                                  'GET', '/preview'))[0], 200)

    async def test_retention_permissions_integrity_and_cross_service_scope(self):
        with patch('pr0tect.evidence.KEEP', 2):
            for _ in range(3):
                self.log.capture('127.0.0.1', None, 400)
            self.assertEqual(len(self.log.entries()), 2)
        denied = Inventory(self.inventory._db, self.inventory.tenant, 'absent')
        with self.assertRaises(Invalid):
            Evidence(denied, 'portal')
        dest = self.state / 'export.json'
        result = self.log.save(dest)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.log.verify(dest.read_bytes())['sha256'], result['sha256'])
        with self.assertRaises(FileExistsError):
            self.log.save(dest)
        with self.assertRaises(Invalid):
            Evidence(self.inventory, 'origin').verify(dest.read_bytes())
        packet = json.loads(dest.read_bytes())
        packet['manifest']['entries'][0]['method'] = 'GET'
        packet['sha256'] = digest(encode(packet['manifest']))
        with self.assertRaises(Invalid):
            self.log.verify(encode(packet))
        with patch('pr0tect.evidence.utcnow', return_value=utcnow() + timedelta(days=8)):
            self.assertFalse(self.log.entries())
        self.log.capture('127.0.0.1', None, 400)
        with self.inventory._write():
            self.inventory._db.execute("UPDATE events SET metadata='{}' WHERE kind='decoy'")
        with self.assertRaises(Invalid):
            self.log.export()

    @patch('pr0tect.reporting.http.client.HTTPSConnection')
    async def test_preview_consent_expiry_cancellation_and_delivery(self, client):
        self.log.capture('192.0.2.8', None, 400)
        for url in ['http://reports.example/', 'https://a:b@reports.example/',
                    'https://reports.example/ingest?secret=x', 'https://reports.example:65536/path']:
            with self.assertRaises(Invalid):
                reporting.preview(self.log, url)
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR, 'missing')
        pending = reporting.preview(self.log, COLLECTOR)
        self.assertEqual(pending['outgoing'], dict(schema='pr0tect-counts-v1', observations=1,
                                                   methods={'other': 1}, incomplete=1))
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR + '2', pending['approval'])
        with patch('pr0tect.reporting.utcnow', return_value=utcnow() + timedelta(minutes=6)):
            with self.assertRaises(Invalid):
                reporting.deliver(self.log, COLLECTOR, pending['approval'])
        reporting.cancel(self.log)
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR, pending['approval'])
        pending = reporting.preview(self.log, COLLECTOR)
        self.log.capture('192.0.2.19', None, 400)
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR, pending['approval'])
        client.assert_not_called()
        pending = reporting.preview(self.log, COLLECTOR)
        conn = client.return_value
        conn.getresponse.return_value.__enter__.return_value.status = 204
        result = reporting.deliver(self.log, COLLECTOR, pending['approval'])
        self.assertEqual(result['observations'], 2)
        self.assertEqual(json.loads(conn.request.call_args.kwargs['body']), pending['outgoing'])
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR, pending['approval'])
        self.assertEqual(conn.request.call_count, 1)
        pending = reporting.preview(self.log, COLLECTOR)
        conn.getresponse.return_value.__enter__.return_value.status = 302
        with self.assertRaises(Invalid):
            reporting.deliver(self.log, COLLECTOR, pending['approval'])
        self.assertEqual(conn.request.call_count, 2)

    @patch('pr0tect.reporting.http.client.HTTPSConnection')
    async def test_separate_opt_ins_and_independent_cancellation(self, client):
        self.log.capture('192.0.2.8', None, 400)
        url = 'https://community.example/submissions'
        conn = client.return_value
        conn.getresponse.return_value.__enter__.return_value.status = 202
        with patch.dict('os.environ', {}, clear=True), self.assertRaises(Invalid):
            reporting.destination('community')
        with patch.dict('os.environ', PR0TECT_COMMUNITY_COLLECTOR=url):
            self.assertEqual(reporting.destination('community'), url)
            with self.assertRaises(Invalid):
                reporting.destination('community', COLLECTOR)
            with self.assertRaises(Invalid):
                reporting.preview(self.log, url, channel='other')
            private = reporting.preview(self.log, COLLECTOR, channel='private')
            community = reporting.preview(self.log, url, channel='community')
            self.assertNotEqual(private['approval'], community['approval'])
            self.assertEqual(private['outgoing'], community['outgoing'])
            with self.assertRaises(Invalid):
                reporting.deliver(self.log, url, private['approval'], channel='community')
            with self.assertRaises(Invalid):
                reporting.deliver(self.log, COLLECTOR, community['approval'], channel='private')
            reporting.cancel(self.log, channel='community')
            with self.assertRaises(Invalid):
                reporting.deliver(self.log, url, community['approval'], channel='community')
            client.assert_not_called()
            reporting.deliver(self.log, COLLECTOR, private['approval'], channel='private')
            self.assertEqual(client.call_args.args[0], 'reports.example')
            community = reporting.preview(self.log, url, channel='community')
            reporting.cancel(self.log, channel='private')
            reporting.deliver(self.log, url, community['approval'], channel='community')
            self.assertEqual(client.call_args.args[0], 'community.example')
            self.assertEqual(conn.request.call_count, 2)
            self.assertEqual(conn.request.call_args.kwargs['body'], encode(community['outgoing']))
