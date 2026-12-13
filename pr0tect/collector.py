"""Optional collector application for anonymous counts. No listener or automatic promotion."""
from datetime import timedelta
import json
import re

from .evidence import METHODS, encode
from .profile import Invalid, _unique
from .store import digest, utcnow

MAX_BODY = 1024
MAX_PENDING = 10000


def validate(raw):
    """The only accepted report is the fixed counts-only schema."""
    try:
        if not raw or len(raw) > MAX_BODY:
            raise ValueError
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        if (not isinstance(obj, dict) or set(obj) != {'schema', 'observations', 'methods', 'incomplete'}
                or obj['schema'] != 'pr0tect-counts-v1'):
            raise ValueError
        methods, size, partial = obj['methods'], obj['observations'], obj['incomplete']
        if (type(size) is not int or not 1 <= size <= 500 or type(partial) is not int
                or not 0 <= partial <= size or not isinstance(methods, dict) or not methods
                or set(methods) - METHODS or any(type(n) is not int or n < 1 for n in methods.values())
                or sum(methods.values()) != size or partial > methods.get('other', 0)):
            raise ValueError
        return obj
    except (ValueError, RecursionError, TypeError) as error:
        raise Invalid('Invalid aggregate report.') from error


class Collector:
    """A WSGI receiver with a separate operator-supplied SQLite connection per deployment."""
    def __init__(self, db):
        self.db = db
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS pending_counts (
                    day TEXT NOT NULL, checksum TEXT NOT NULL, report TEXT NOT NULL,
                    PRIMARY KEY(day,checksum))""")

    def receive(self, raw):
        body = encode(validate(raw))
        now = utcnow()
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute('DELETE FROM pending_counts WHERE day<?',
                            ((now.date() - timedelta(days=6)).isoformat(),))
            if self.db.execute('SELECT COUNT(*) FROM pending_counts').fetchone()[0] >= MAX_PENDING:
                return '503 Service Unavailable'
            # Identical counts on the same UTC day collapse into one untrusted sample.
            self.db.execute('INSERT OR IGNORE INTO pending_counts VALUES (?,?,?)',
                            (now.date().isoformat(), digest(body), body.decode()))
        return '202 Accepted'

    def __call__(self, environ, start_response):
        status = '400 Bad Request'
        if environ.get('wsgi.url_scheme') != 'https':
            status = '403 Forbidden'
        elif environ.get('REQUEST_METHOD') != 'POST':
            status = '405 Method Not Allowed'
        elif environ.get('PATH_INFO') != '/v1/counts' or environ.get('QUERY_STRING'):
            status = '404 Not Found'
        elif environ.get('CONTENT_TYPE') != 'application/json':
            status = '415 Unsupported Media Type'
        else:
            length = environ.get('CONTENT_LENGTH', '')
            if re.fullmatch('[1-9][0-9]{0,3}', length) and int(length) <= MAX_BODY:
                raw = environ['wsgi.input'].read(int(length))
                if len(raw) == int(length):
                    try:
                        status = self.receive(raw)
                    except Invalid:
                        pass
        start_response(status, [('Content-Length', '0'), ('Cache-Control', 'no-store')])
        return [b'']
