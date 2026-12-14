"""Collector-side review plus two isolated TLS destinations with counts-only reports."""
from contextlib import contextmanager
from datetime import timedelta
import io
import json
import os
import sqlite3
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab_support import Account, save
from pr0tect import reporting
from pr0tect.certificates import LabTLS
from pr0tect.collector import Collector
from pr0tect.corroboration import ReviewDesk, attest
from pr0tect.evidence import Evidence, encode
from pr0tect.lab import profile
from pr0tect.profile import Invalid
from pr0tect.publisher import public
from pr0tect.store import digest, utcnow

SAMPLE = encode(dict(schema='pr0tect-counts-v1', observations=12, methods={'GET':10, 'POST':2}, incomplete=0))


def capture(evidence, method=b'GET', n=10, lost=0):
    head = SimpleNamespace(method=method, target=b'/sensitive?token=PRIVATE')
    for _ in range(n):
        evidence.capture('192.0.2.123', SimpleNamespace(head=head, body=b'PRIVATE'), 404, lost=lost)


class Handler(WSGIRequestHandler):
    def get_environ(self):
        return dict(super().get_environ(), HTTPS='on')

    def log_message(self, *args):
        pass


@contextmanager
def destination(tls, receiver):
    calls = []
    def endpoint(environ, start_response):
        raw = environ['wsgi.input'].read(int(environ['CONTENT_LENGTH']))
        calls.append(raw)
        environ['wsgi.input'] = io.BytesIO(raw)
        return receiver(environ, start_response)
    with make_server('127.0.0.1', 0, endpoint, handler_class=Handler) as server:
        server.socket = tls.context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval':.05}, daemon=True)
        worker.start()
        try:
            yield f'https://localhost:{server.server_port}/v1/counts', calls
        finally:
            server.shutdown()
            worker.join(timeout=5)


class ExchangeTests(unittest.TestCase):
    def site(self, name):
        path = self.folder/name
        account = Account(path, tenant=name)
        session = account.open()
        inv = session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        save(inv, encode(dict(json.loads(profile('localhost',8443)), tenant=name)))
        return Evidence(inv,'portal')

    def receiver(self):
        db = sqlite3.connect(':memory:', check_same_thread=False)
        self.addCleanup(db.close)
        return Collector(db)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.evidence = self.site('north')
        self.inbox = self.receiver()
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.trust = {public(key):group for key,group in zip(self.keys,('one','one','two'))}
        self.desk = ReviewDesk(self.inbox, 'counts', self.trust)
        self.inbox.receive(SAMPLE)
        self.day, self.sample = self.inbox.db.execute('SELECT day,checksum FROM pending_counts').fetchone()

    def vote(self, index, decision='confirm'):
        return self.desk.submit(attest(self.keys[index],'counts', self.day, SAMPLE, decision))

    def review(self, **kwargs):
        result = self.desk.review(self.day,self.sample,self.evidence, **kwargs)
        self.assertFalse(result['enforcement'])
        return result['state']

    def test_two_independent_destinations_exact_bytes_and_cancellation(self):
        log = self.evidence
        capture(log)
        capture(log, b'POST', 2)
        tls = LabTLS(self.folder/'north',log.inventory,'portal')
        tls.refresh()
        private = self.receiver()
        with destination(tls, private) as (left, sent), destination(tls, self.inbox) as (right, shared):
            with patch.dict(os.environ, SSL_CERT_FILE=str(tls.public_root), PR0TECT_COMMUNITY_COLLECTOR=right):
                internal = reporting.preview(log,left)
                external = reporting.preview(log,right,channel='community')
                self.assertEqual((sent,shared),([],[]))
                for check in (internal,external):
                    self.assertEqual(encode(check['outgoing']), SAMPLE)
                with self.assertRaises(Invalid):
                    reporting.deliver(log,right,internal['approval'],channel='community')
                reporting.cancel(log, channel='community')
                with self.assertRaises(Invalid):
                    reporting.deliver(log,right,external['approval'],channel='community')
                reporting.deliver(log,left,internal['approval'])
                self.assertEqual((sent,shared),([SAMPLE],[]))
                fresh = reporting.preview(log,right,channel='community')
                reporting.deliver(log,right,fresh['approval'],channel='community')
                with self.assertRaises(Invalid):
                    reporting.deliver(log,right,fresh['approval'],channel='community')
        self.assertEqual((sent,shared),([SAMPLE],[SAMPLE]))
        for collector in (private,self.inbox):
            rows = collector.db.execute('SELECT report FROM pending_counts').fetchall()
            self.assertEqual(rows, [(SAMPLE.decode(),)])
        self.assertEqual(self.review(),'unconfirmed')
        self.vote(0)
        self.vote(2)
        # Separate local site, independent of the sender and the two signers.
        second = self.site('south')
        capture(second, n=11)
        self.assertEqual(self.desk.review(self.day,self.sample,second)['state'],'reviewable')
        self.vote(2,'dispute')
        self.assertEqual(self.desk.review(self.day,self.sample,second)['state'],'disputed')

    def test_deduplication_group_quorum_and_persistent_dispute(self):
        capture(self.evidence)
        self.inbox.receive(json.dumps(json.loads(SAMPLE),indent=2).encode())
        self.assertTrue(self.vote(0))
        self.assertFalse(self.vote(0))
        self.vote(1)
        self.assertEqual(self.review(), 'unconfirmed')
        self.vote(2)
        self.assertEqual(self.review(), 'reviewable')
        with patch('pr0tect.corroboration.MAX_VOTES', 3):
            self.assertEqual(self.review(), 'storage_full')
            with self.assertRaises(Invalid):
                self.vote(1, 'dispute')
        reopened = ReviewDesk(self.inbox,'counts',{public(self.keys[0]):'one'})
        self.assertEqual(reopened.review(self.day,self.sample,self.evidence)['state'],'unconfirmed')
        self.vote(1, 'dispute')
        self.assertEqual(self.review(), 'disputed')
        self.assertEqual(reopened.review(self.day,self.sample,self.evidence)['state'],'disputed')

    def test_untrusted_tampered_and_cross_collector_votes(self):
        valid = attest(self.keys[0], 'counts', self.day, SAMPLE, 'confirm')
        for bad in (attest(Ed25519PrivateKey.generate(), 'counts', self.day, SAMPLE, 'confirm'),
                    attest(self.keys[0],'other',self.day,SAMPLE,'confirm'),
                    valid.replace(b'confirm',b'dispute'), valid.replace(self.sample.encode(),b'0'*64),
                    valid.replace(b'"day"',b'"day":null,"day"'), b' '*2049):
            with self.assertRaises(Invalid):
                self.desk.submit(bad)
        self.assertEqual(self.inbox.db.execute('SELECT count(*) FROM count_reviews').fetchone()[0], 0)
        self.vote(0)
        self.vote(2)
        with self.inbox.db:
            self.inbox.db.execute('UPDATE count_reviews SET signature=?',('0'*128,))
        with self.assertRaises(Invalid):
            self.review()

    def test_local_replay_requires_complete_matching_evidence(self):
        self.vote(0)
        self.vote(2)
        self.assertEqual(self.review(), 'insufficient_local')
        capture(self.evidence, b'POST')
        self.assertEqual(self.review(), 'local_mismatch')
        capture(self.evidence, n=11)
        self.assertEqual(self.review(), 'reviewable')
        self.assertEqual(self.review(pending_drops=1), 'insufficient_local')
        capture(self.evidence, n=1, lost=1)
        self.assertEqual(self.review(), 'insufficient_local')
        db = self.evidence.db
        with db:
            db.execute("UPDATE events SET metadata='{}' WHERE kind='decoy'")
        with self.assertRaises(Invalid):
            self.review()

    def test_small_and_ambiguous_counts_cannot_qualify(self):
        capture(self.evidence)
        for methods in ({'GET':9},{'GET':6,'POST':6},{'other':20}):
            raw = encode(dict(json.loads(SAMPLE),observations=sum(methods.values()), methods=methods))
            self.inbox.receive(raw)
            for key in self.keys:
                self.desk.submit(attest(key,'counts',self.day,raw,'confirm'))
            self.assertEqual(self.desk.review(self.day,digest(raw),self.evidence)['state'],'insufficient_sample')

    def test_expiry_and_corrupt_samples_are_not_trusted(self):
        self.vote(0)
        future = utcnow()+timedelta(days=8)
        with patch('pr0tect.corroboration.utcnow', return_value=future), self.assertRaises(Invalid):
            self.review()
        with self.inbox.db:
            self.inbox.db.execute("UPDATE pending_counts SET report=replace(report,'GET','PUT')")
        with self.assertRaises(Invalid):
            self.review()
        with patch('pr0tect.collector.utcnow', return_value=future):
            self.inbox.receive(SAMPLE)
        self.assertEqual(self.inbox.db.execute('SELECT count(*) FROM count_reviews').fetchone()[0],0)
