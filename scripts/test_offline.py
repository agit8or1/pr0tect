"""Disconnected imports and shared recalls with synthetic authorities and loopback sites."""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_dashboard
from lab_support import Account
from pilot_support import Canary
from pr0tect import advisories, client_report, offline
from pr0tect.__main__ import arguments, execute
from pr0tect.exposure import signals
from pr0tect.lab import ROOT
from pr0tect.profile import Invalid
from pr0tect.publisher import public
from pr0tect.rollout import Stage
from pr0tect.store import stamp, utcnow
from pr0tect.update_lab import UpdateLab

RAW = (ROOT / 'examples/atlas-osv.json').read_bytes()


def grant(root, signer, epoch=1, revoked=()):
    return offline.issue(root, offline.AUTHORITY, 'vendor', 'osv', epoch=epoch, issuer=public(signer),
                         revoked=list(revoked), expires=stamp(utcnow()+timedelta(days=30)))


def packet(key, raw=RAW, seq=1, epoch=1, **options):
    return offline.manifest(key, 'vendor', 'osv', raw, sequence=seq, epoch=epoch, terms='Synthetic',
                            expires=options.get('expires', stamp(utcnow()+timedelta(days=1))))


def notice(root, *content, seq=1):
    return offline.issue(root, offline.RECALL, 'vendor', 'osv', sequence=seq, withdrawn=list(content))


def install(inv, signed, raw=RAW):
    review = offline.update(inv, 'vendor', signed, raw)
    return offline.update(inv, 'vendor', signed, raw, approval=review['approval'])


class Disconnected(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.account = Account(self.folder/'site')
        session = self.account.open()
        self.inv = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        self.root, self.key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.authority = grant(self.root, self.key)
        self.signed = packet(self.key)

    def pin(self, authority=None, root=None):
        return offline.authorize(self.inv, 'vendor', 'osv', public(root or self.root),
                                 authority or self.authority)

    def test_air_gap_cli_preview_approval_recheck_and_receipt(self):
        def cli(*args):
            return execute(arguments(list(map(str, args))), self.inv)
        envelope, raw = self.folder/'packet', self.folder/'snapshot'
        with patch('socket.create_connection', side_effect=AssertionError('unexpected connection')):
            envelope.write_text(json.dumps(self.authority))
            cli('feed-authority', 'vendor', 'osv', envelope, '--root-key', public(self.root))
            raw.write_bytes(RAW)
            envelope.write_text(json.dumps(self.signed))
            changes = self.inv._db.total_changes
            review = cli('feed-preview', 'vendor', envelope, raw)
            self.assertFalse(review['applied'])
            self.assertEqual(self.inv._db.total_changes, changes)
            self.assertEqual(cli('feed-status')[0]['state'], 'awaiting')
            apply = ('feed-import', 'vendor', envelope, raw, '--approve-sha256')
            with self.assertRaises(Invalid):
                cli(*apply, '0'*64)
            raw.write_bytes(RAW + b' ')
            with self.assertRaises(Invalid):
                cli(*apply, review['approval'])
            raw.write_bytes(RAW)
            self.assertEqual(cli(*apply, review['approval'])['status'], 'updated')
            with self.assertRaises(Invalid):
                cli(*apply, review['approval'])
            self.assertEqual(install(self.inv, packet(self.key, seq=2))['status'], 'unchanged')
            self.assertEqual(len(advisories.history(self.inv,'vendor')), 1)
            self.assertEqual(cli('feed-status')[0]['sequence'], 2)
            envelope.write_text(json.dumps(notice(self.root, review['content'])))
            cli('feed-recall', 'vendor', envelope)
            self.assertEqual(cli('feed-status')[0]['state'], 'recalled')

    def test_packet_integrity_scope_time_and_file_limits(self):
        with self.assertRaises(Invalid):
            install(self.inv, self.signed)
        self.pin()
        changed = deepcopy(self.signed)
        changed['data']['terms'] = 'New terms'
        for item in (changed, self.authority, dict(self.signed, unexpected=True),
                     packet(Ed25519PrivateKey.generate()), dict(self.signed, signature='x')):
            with self.assertRaises(Invalid):
                install(self.inv, item)
        with self.assertRaises(Invalid):
            offline.authorize(self.inv, 'other', 'osv', public(self.root), self.authority)
        with self.assertRaises(Invalid):
            packet(self.key, expires=stamp(utcnow()+timedelta(days=8)))
        with patch('pr0tect.advisories.utcnow', return_value=utcnow()+timedelta(days=2)):
            with self.assertRaises(Invalid):
                install(self.inv, self.signed)
        path = self.folder/'packet'
        for raw in (b'{"signature":"a","signature":"b"}', b' '*offline.MAX_PACKET + b'1', b'\xff'):
            path.write_bytes(raw)
            with self.assertRaises(Invalid):
                offline.read_packet(path)
        self.assertEqual(offline.status(self.inv)[0]['state'], 'awaiting')

    def test_epoch_revocation_and_sequence_persist_through_rotation(self):
        self.pin()
        install(self.inv, self.signed)
        new, wrong = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        revoked = [public(self.key)]
        with self.assertRaises(Invalid):
            self.pin(grant(wrong, new, 2, revoked), wrong)
        with self.assertRaises(Invalid):
            self.pin(grant(self.root, new, 2))
        self.pin(grant(self.root, new, 2, revoked))
        self.assertEqual(advisories.feeds(self.inv)[0]['status'], 'rotated')
        for invalid in (packet(self.key, seq=2), packet(self.key, seq=2, epoch=2), packet(new, epoch=2)):
            with self.assertRaises(Invalid):
                install(self.inv, invalid)
        install(self.inv, packet(new, seq=2, epoch=2))
        self.assertEqual(offline.status(self.inv)[0]['state'], 'current')
        with self.assertRaises(Invalid):
            self.pin(grant(self.root, self.key, 3, [public(new)]))

    def test_stale_review_and_clock_regression(self):
        self.pin()
        install(self.inv, self.signed)
        expired = utcnow()+timedelta(days=2)
        self.assertEqual(offline.status(self.inv, utcnow()-timedelta(days=1))[0]['state'], 'clock_error')
        with patch('pr0tect.advisories.utcnow', return_value=expired):
            self.assertEqual(advisories.feeds(self.inv)[0]['status'], 'expired')
            self.assertEqual(client_report._catalog(self.inv, expired)[1], 'needs review')

    def test_signed_catalog_and_score_expiry_are_independent_of_score_age(self):
        now = utcnow()
        score = dict(cve='CVE-2099-0001', epss='0.39', date=now.date().isoformat())
        samples = {'kev': (ROOT/'examples/atlas-kev.json').read_bytes(),
                   'epss': json.dumps(dict(status='OK', total=1, data=[score])).encode()}
        for source, raw in samples.items():
            trust = offline.issue(self.root, offline.AUTHORITY, source, source, epoch=1, revoked=[],
                                  issuer=public(self.key), expires=stamp(now+timedelta(days=30)))
            offline.authorize(self.inv, source, source, public(self.root), trust)
            signed = offline.manifest(self.key, source, source, raw, epoch=1, sequence=1,
                                      terms='Synthetic', expires=stamp(now+timedelta(hours=1)))
            token = offline.update(self.inv, source, signed, raw)['approval']
            offline.update(self.inv, source, signed, raw, approval=token)
        def latest():
            return next(advisories.groups(advisories.feeds(self.inv)))
        self.assertTrue(latest()['listed'])
        self.assertTrue(signals(latest(), now)['signals'][0]['fresh'])
        later = now + timedelta(hours=2)
        with patch('pr0tect.advisories.utcnow', return_value=later):
            self.assertEqual(signals(latest(), later)['likelihood'], 'unknown')

    def test_rollback_on_failure_and_receipt_integrity(self):
        self.pin()
        with patch('pr0tect.offline.accept', side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                install(self.inv, self.signed)
        self.assertEqual(advisories.feeds(self.inv), [])
        self.assertEqual(offline.status(self.inv)[0]['sequence'], 0)
        install(self.inv, self.signed)
        db = self.inv._db
        receipt = json.loads(db.execute('SELECT receipt FROM feed_authorities').fetchone()[0])
        receipt['revision'] += 1
        with db:
            db.execute('UPDATE feed_authorities SET receipt=?', (json.dumps(receipt),))
        with self.assertRaises(Invalid):
            advisories.feeds(self.inv)

    def test_no_unsigned_override_or_viewer_write(self):
        advisories.ingest(self.inv, 'manual', 'osv', 'Synthetic', RAW)
        with self.assertRaises(Invalid):
            offline.authorize(self.inv, 'manual', 'osv', public(self.root),
                              offline.issue(self.root, offline.AUTHORITY, 'manual', 'osv', epoch=1,
                                            issuer=public(self.key), revoked=[],
                                            expires=self.authority['data']['expires']))
        self.pin()
        with self.assertRaises(Invalid):
            advisories.ingest(self.inv, 'vendor', 'osv', 'Synthetic', RAW)
        with self.inv._db:
            self.inv._db.execute("UPDATE operators SET role='viewer',seed=NULL")
        self.assertEqual(offline.status(self.inv)[0]['state'], 'awaiting')
        with self.assertRaises(Invalid):
            install(self.inv, self.signed)
        with self.assertRaises(Invalid):
            offline.recall(self.inv, 'vendor', notice(self.root, '0'*64))

    def test_recalls_survive_reopen_and_quarantine_reformatted_aliases(self):
        self.pin()
        install(self.inv, self.signed)
        content = offline.status(self.inv)[0]['content']
        reformatted = json.dumps(json.loads(RAW), sort_keys=True).encode()
        advisories.ingest(self.inv, 'mirror', 'osv', 'Synthetic', reformatted)
        with self.assertRaises(Invalid):
            offline.recall(self.inv, 'vendor', notice(self.key, content))
        first = notice(self.root, content)
        offline.recall(self.inv, 'vendor', first)
        for invalid in (first, notice(self.root, 'f'*64, seq=2)):
            with self.assertRaises(Invalid):
                offline.recall(self.inv, 'vendor', invalid)
        offline.recall(self.inv, 'vendor', notice(self.root, content, 'f'*64, seq=2))
        with self.account.open() as site:
            self.assertEqual(offline.status(site)[0]['recall_sequence'], 2)
            for item in advisories.feeds(site):
                self.assertEqual((item['status'], item['records']), ('recalled', {}))
            self.assertTrue(advisories.history(site, 'vendor', 1)['records'])
            with self.assertRaises(Invalid):
                install(site, packet(self.key, reformatted, 2), reformatted)
            with self.assertRaises(Invalid):
                advisories.ingest(site, 'alias', 'osv', 'Synthetic', RAW)


class LiveRecall(Canary, unittest.IsolatedAsyncioTestCase):
    async def test_disconnected_trial_stops_at_feed_expiry(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        root, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        def short_lived(inv, source, kind, terms, raw):
            offline.authorize(inv, source, kind, public(root), grant(root, signer))
            signed = packet(signer, raw, expires=stamp(utcnow()+timedelta(minutes=5)))
            install(inv, signed, raw)
        with patch('pilot_support.ingest', side_effect=short_lived):
            await self.start_lab()
        await self.activate()
        self.clock += timedelta(minutes=6)
        self.assertEqual((await self.call())[0], 200)
        self.assertEqual(self.stage.state['mode'], 'suspended')

    async def test_two_independent_gateways_reconnect_at_different_times(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        other = Canary()
        other.addCleanup, other.addAsyncCleanup = self.addCleanup, self.addAsyncCleanup
        other.assertEqual = self.assertEqual
        other.setUp()
        root, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        grant_packet = grant(root, signer)
        shared = []

        def signed_feed(inv, source, kind, terms, raw):
            offline.authorize(inv, source, kind, public(root), grant_packet)
            if not shared:
                shared.append(packet(signer, raw))
            install(inv, shared[0], raw)

        with patch('pilot_support.ingest', side_effect=signed_feed):
            await self.start_lab()
            await other.start_lab()
        await self.activate()
        await other.activate()
        content = offline.status(self.inv)[0]['content']
        withdrawal = notice(root, content)
        offline.recall(self.inv, 'vendor', withdrawal)
        self.assertEqual((await self.call())[0], 200)
        self.assertEqual(self.stage.state['mode'], 'suspended')
        self.assertEqual((await other.call())[0], 403)
        offline.recall(other.inv, 'vendor', withdrawal)
        self.assertEqual((await other.call())[0], 200)
        self.assertEqual(other.stage.state['mode'], 'suspended')
        for site in (self, other):
            restarted = Stage(site.inv, 'portal', site.trust)
            with self.assertRaises(Invalid):
                restarted.monitor(site.token)
            with self.assertRaises(Invalid):
                site.bundle(2)


class SignedPanel(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_dashboard.DashboardTests.asyncSetUp
    call = test_dashboard.DashboardTests.call

    async def test_fixed_update_and_recall_require_fresh_single_use_review(self):
        self.app.updates = UpdateLab(self.app.gateway.inventory, RAW)
        preview, confirm = '/api/updates/preview', '/api/updates/confirm'
        self.assertEqual((await self.call(preview, 'POST', dict(self.auth, Origin='null')))[0], 403)
        self.assertEqual((await self.call(confirm, 'POST', self.auth))[0], 400)
        for state in ('expired', 'current', 'recalled'):
            code, _, out = await self.call(preview, 'POST', self.auth)
            self.assertEqual(code, 200)
            auth = {**self.auth, 'X-Pr0tect-Review': json.loads(out)['ticket']}
            if state == 'expired':
                ticket, _, item = self.app.updates.pending
                self.app.updates.pending = ticket, 0, item
                self.assertEqual((await self.call(confirm, 'POST', auth))[0], 400)
                continue
            code, _, out = await self.call(confirm, 'POST', auth)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(out)['signedFeeds'][0]['state'], state)
            self.assertEqual((await self.call(confirm, 'POST', auth))[0], 400)
