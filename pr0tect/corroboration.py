"""Local operator review of anonymous counts. Never export evidence or authorize a rule."""
from datetime import date, timedelta
import json
import re

from .collector import validate
from .evidence import DAYS, KEEP, encode
from .profile import Invalid, _shape, _unique, _utc, identifier
from .publisher import public, sign, verify
from .store import digest, utcnow

DOMAIN = 'pr0tect-count-review-v1'
MINIMUM = 10
MAX_VOTES = 20000


def _subject(scope, day, checksum, issuer, decision):
    if (not isinstance(day, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', day)
            or any(not isinstance(s, str) or not re.fullmatch('[0-9a-f]{64}', s) for s in (checksum,issuer))
            or decision not in ('confirm','dispute')):
        raise Invalid('Invalid review subject.')
    return dict(collector=identifier(scope), day=day, checksum=checksum, issuer=issuer, decision=decision)


def attest(key, scope, day, raw, decision):
    """Detached decision by a reviewer who has independently checked the aggregate."""
    subject = _subject(scope, day, digest(encode(validate(raw))), public(key), decision)
    return encode(dict(data=subject, signature=sign(key, DOMAIN, subject)))


def _pattern(counts):
    # Only a strict majority can be compared. An unrecognized verb is not a signal.
    size = counts['observations']
    if size < MINIMUM:
        return None
    if counts['incomplete']*2 > size:
        return 'incomplete'
    return next((k for k,n in counts['methods'].items() if k != 'other' and n*2 > size), None)


class ReviewDesk:
    """Operator-side API. The receiver never accepts reviewer keys or decisions over HTTP."""
    def __init__(self, collector, scope, reviewers):
        self.db, self.scope = collector.db, identifier(scope)
        if (not isinstance(reviewers, dict) or len(reviewers) > 32 or
                any(not isinstance(k, str) or not re.fullmatch('[0-9a-f]{64}', k) for k in reviewers)):
            raise Invalid('Supply at most 32 pinned reviewer public keys.')
        self.reviewers = {k:identifier(group) for k,group in reviewers.items()}
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS count_reviews (
                scope TEXT, day TEXT, checksum TEXT, issuer TEXT, decision TEXT, signature TEXT,
                PRIMARY KEY(scope,day,checksum,issuer,decision))""")
            self.db.execute("CREATE INDEX IF NOT EXISTS count_review_expiry ON count_reviews(day,checksum)")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS expire_count_reviews
                AFTER DELETE ON pending_counts BEGIN
                DELETE FROM count_reviews WHERE day=OLD.day AND checksum=OLD.checksum;
                END""")

    def _sample(self, day, checksum):
        try:
            age = utcnow().date() - date.fromisoformat(day)
        except (TypeError, ValueError):
            raise Invalid('Invalid review day.') from None
        if not timedelta() <= age < timedelta(days=DAYS):
            raise Invalid('Outside the retained review window.')
        row = self.db.execute('SELECT report FROM pending_counts WHERE day=? AND checksum=?',
                              (day,checksum)).fetchone()
        if not row:
            raise Invalid('Unknown sample.')
        counts = validate(row[0].encode())
        if digest(encode(counts)) != checksum:
            raise Invalid('Stored sample failed verification.')
        return counts

    def submit(self, raw):
        """Keep both decisions if an issuer contradicts itself. Duplicate votes carry no weight."""
        if not isinstance(raw, bytes) or not 0 < len(raw) <= 2048:
            raise Invalid('Invalid review size.')
        try:
            packet = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            raise Invalid('Malformed review.') from None
        _shape(packet, {'data','signature'})
        data, signature = packet['data'], packet['signature']
        _shape(data, {'collector','day','checksum','issuer','decision'})
        fields = (self.scope, data['day'], data['checksum'], data['issuer'], data['decision'])
        if (_subject(*fields) != data or data['issuer'] not in self.reviewers or
                not isinstance(signature,str) or not re.fullmatch('[0-9a-f]{128}', signature)):
            raise Invalid('Untrusted or incorrectly scoped review.')
        verify(data['issuer'], DOMAIN, data, signature)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self._sample(data['day'], data['checksum'])
            if self.db.execute('SELECT count(*) FROM count_reviews').fetchone()[0] >= MAX_VOTES:
                raise Invalid('Review storage full.')
            return self.db.execute('INSERT OR IGNORE INTO count_reviews VALUES(?,?,?,?,?,?)',
                                   (*fields,signature)).rowcount == 1

    def review(self, day, checksum, evidence, *, pending_drops=0):
        """Require two independent groups plus agreement with authenticated local observations."""
        evidence.inventory.require(admin=True)
        entries = evidence.entries()
        now = utcnow()
        incomplete = (pending_drops != 0 or len(entries) >= KEEP or
                      any(i['lost_before'] or not timedelta() <= now-_utc(i['at']) < timedelta(days=DAYS)
                          for i in entries))
        local = None if incomplete else _pattern(evidence.aggregate(entries))
        groups, disputed = set(), False
        with self.db:
            self.db.execute('BEGIN')
            signal = _pattern(self._sample(day, checksum))
            full = self.db.execute('SELECT count(*) FROM count_reviews').fetchone()[0] >= MAX_VOTES
            rows = self.db.execute("""SELECT issuer,decision,signature FROM count_reviews
                                   WHERE scope=? AND day=? AND checksum=?""", (self.scope,day,checksum))
            for key, decision, signature in rows:
                verify(key, DOMAIN, _subject(self.scope, day, checksum, key, decision), signature)
                if decision == 'dispute':
                    disputed = True
                elif key in self.reviewers:
                    groups.add(self.reviewers[key])
        if disputed:
            state = 'disputed'
        elif full:
            # Never return a positive result if the desk cannot record another objection.
            state = 'storage_full'
        elif signal is None:
            state = 'insufficient_sample'
        elif len(groups) < 2:
            state = 'unconfirmed'
        elif not local:
            state = 'insufficient_local'
        elif signal != local:
            state = 'local_mismatch'
        else:
            state = 'reviewable'
        return dict(state=state, sample=checksum, signal=signal, groups=len(groups), local=local,
                    minimum=MINIMUM, observations=len(entries), enforcement=False)
