"""Receiver contract checks with in-memory connections and synthetic reports only."""
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from pr0tect.collector import Collector, validate
from pr0tect.evidence import Evidence, encode
from pr0tect.profile import Invalid


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.receiver = Collector(self.db)
        self.example = Evidence.aggregate([dict(method='GET', path_class='root'),
                                           dict(method='other', path_class='incomplete')])

    def submit(self, raw, **extra):
        environ = {'CONTENT_LENGTH': str(len(raw)), 'CONTENT_TYPE': 'application/json',
                   'wsgi.input': io.BytesIO(raw), 'wsgi.url_scheme': 'https',
                   'PATH_INFO': '/v1/counts', 'REQUEST_METHOD': 'POST',
                   'REMOTE_ADDR': '192.0.2.1', 'HTTP_USER_AGENT': 'PRIVATE'}
        result = []
        self.receiver(dict(environ, **extra), lambda status, headers: result.append(status))
        return int(result[0].split()[0])

    def test_counts_only_and_bounded_quarantine(self):
        self.assertEqual(self.submit(encode(self.example)), 202)
        self.assertEqual(self.submit(json.dumps(self.example, indent=2).encode()), 202)
        rows = self.db.execute('SELECT * FROM pending_counts').fetchall()
        self.assertEqual(len(rows), 1)
        self.assertNotIn('192.0.2.1', str(rows))
        self.assertNotIn('PRIVATE', str(rows))
        self.assertEqual(json.loads(rows[0][2]), self.example)
        with patch('pr0tect.collector.MAX_PENDING', 1):
            self.assertEqual(self.submit(encode(self.example)), 503)

    def test_reject_extra_identifiers_malformed_and_inconsistent_counts(self):
        for bad in [dict(tenant='atlas'), dict(methods={'GET': 1}), dict(incomplete=True),
                    dict(methods={'other': 1, 'PRIVATE': 1}), dict(incomplete=2),
                    dict(observations=501), dict(schema='unknown')]:
            self.assertEqual(self.submit(encode(dict(self.example, **bad))), 400)
        payload = encode(self.example)
        self.assertEqual(self.submit(payload, **{'wsgi.url_scheme': 'http'}), 403)
        self.assertEqual(self.submit(payload, REQUEST_METHOD='GET'), 405)
        self.assertEqual(self.submit(payload, QUERY_STRING='id=sensitive'), 404)
        self.assertEqual(self.submit(payload, CONTENT_LENGTH='9999'), 400)
        with self.assertRaises(Invalid):
            validate(b'{"schema":"a","schema":"b"}')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM pending_counts').fetchone()[0], 0)


class LocalDeliveryTests(unittest.TestCase):
    def test_tls_round_trip_to_an_isolated_receiver(self):
        import os
        import tempfile
        import threading
        from pathlib import Path
        from wsgiref.simple_server import WSGIRequestHandler, make_server

        from lab_support import Account, save
        from pr0tect import reporting
        from pr0tect.certificates import LabTLS
        from pr0tect.lab import profile

        class Handler(WSGIRequestHandler):
            def get_environ(self):
                return dict(super().get_environ(), HTTPS='on')

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'fixture'
            with Account(root).open() as inventory:
                save(inventory, profile('localhost', 8443))
                tls = LabTLS(root, inventory, 'portal')
                tls.refresh()
                log = Evidence(inventory, 'portal')
                log.capture('192.0.2.123', None, 400)
                db = sqlite3.connect(':memory:', check_same_thread=False)
                self.addCleanup(db.close)
                with make_server('127.0.0.1', 0, Collector(db), handler_class=Handler) as server:
                    server.socket = tls.context.wrap_socket(server.socket, server_side=True)
                    worker = threading.Thread(target=server.serve_forever, daemon=True)
                    worker.start()
                    try:
                        dest = f'https://localhost:{server.server_port}/v1/counts'
                        with patch.dict(os.environ, SSL_CERT_FILE=str(tls.public_root),
                                        PR0TECT_COMMUNITY_COLLECTOR=dest):
                            check = reporting.preview(log, dest, channel='community')
                            result = reporting.deliver(log, dest, check['approval'], channel='community')
                            self.assertEqual(result['observations'], 1)
                            body = db.execute('SELECT report FROM pending_counts').fetchone()[0]
                            self.assertEqual(json.loads(body), check['outgoing'])
                            self.assertNotIn('192.0.2.123', body)
                    finally:
                        server.shutdown()
                        worker.join(timeout=5)
