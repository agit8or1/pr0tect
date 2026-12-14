"""Locally authenticated, immutable advisory snapshots for a single service."""
import hmac
import json

from .coverage import fingerprint
from .offline import INVALID_STATUS
from .profile import Invalid

SCHEMA = """CREATE TABLE IF NOT EXISTS advisory_reviews (
 tenant TEXT NOT NULL, service TEXT NOT NULL, review_id TEXT NOT NULL,
 revision INTEGER NOT NULL, payload TEXT NOT NULL, signature TEXT NOT NULL,
 PRIMARY KEY (tenant,service,review_id),
 FOREIGN KEY (tenant,service,revision) REFERENCES revisions(tenant,service,revision))"""
MAX_REPORT = 2 * 1024 * 1024


def _key(report):
    # A new clock reading or an identical feed retry does not create another review.
    sources = [(s['source'], s['revision'], s['sha256'], s['status'] in INVALID_STATUS)
               for s in report['sources']]
    return fingerprint(dict(
        binding=report['coverage']['binding'], sources=sources, window=report['window'],
        id=report['id'], signals=report['signals'], builds=report['instances'],
        states={k: v['status'] for k, v in report['decisions'].items()},
        gaps=report['gaps'], earliest=report['earliest'], latest=report['latest'],
        reviewed=report['reviewed'], leads=report['leads'], unaffected=report['unaffected']))


def _verify(inventory, service, row):
    key = row['review_id']
    expected = inventory._mac(service, 'advisory-v1:' + key, row['payload'])
    if not hmac.compare_digest(expected, row['signature']):
        raise Invalid('Advisory review authentication failed.')
    item = json.loads(row['payload'])
    if (item['tenant'], item['service'], item['review_id']) != (inventory.tenant, service, key):
        raise Invalid('Advisory review scope mismatch.')
    return item


def save(inventory, report):
    service, review_id = report['service'], _key(report)
    if report['tenant'] != inventory.tenant:
        raise Invalid('Cannot save an advisory review from another tenant.')
    document = dict(report, review_id=review_id, saved_by=inventory.user)
    payload = json.dumps(document, sort_keys=True, separators=(',', ':'))
    if len(payload) > MAX_REPORT:
        raise Invalid('The advisory review exceeds the offline retention limit.')
    with inventory._write():
        db = inventory._db
        db.execute(SCHEMA)
        signature = inventory._mac(service, 'advisory-v1:' + review_id, payload)
        db.execute("""INSERT INTO advisory_reviews VALUES(?,?,?,?,?,?)
                       ON CONFLICT(tenant,service,review_id) DO NOTHING""",
                   (inventory.tenant, service, review_id, report['profile_revision'], payload, signature))
        return saved(inventory, service, review_id)


def saved(inventory, service, review_id=None):
    inventory.show(service)
    db = inventory._db
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='advisory_reviews'").fetchone()
    if review_id is not None:
        row = exists and db.execute("""SELECT * FROM advisory_reviews
                  WHERE tenant=? AND service=? AND review_id=?""",
                  (inventory.tenant, service, review_id)).fetchone()
        if not row:
            raise Invalid('No saved review in this scope.')
        return _verify(inventory, service, row)
    if not exists:
        return []
    rows = db.execute("""SELECT * FROM advisory_reviews WHERE tenant=? AND service=?
                      ORDER BY rowid DESC LIMIT 100""", (inventory.tenant, service))
    fields = ('review_id', 'id', 'as_of', 'saved_by', 'profile_revision', 'version_status', 'leads')
    return [{key: item[key] for key in fields} for item in (_verify(inventory, service, r) for r in rows)]
