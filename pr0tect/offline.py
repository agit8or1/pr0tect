"""Local, detached feed signatures, key rotation and cumulative community recalls."""
from datetime import timedelta
import hmac
import json
import re

from .coverage import fingerprint
from .profile import Invalid, _shape, _unique, _utc, identifier, note
from .store import digest, stamp, utcnow

AUTHORITY = 'pr0tect-feed-authority-v1'
UPDATE = 'pr0tect-feed-update-v1'
RECALL = 'pr0tect-feed-recall-v1'
MAX_PACKET = 128 * 1024
SCHEMAS = {
    AUTHORITY: {'source','kind','issued','expires','epoch','issuer','revoked'},
    UPDATE: {'source','kind','issued','expires','epoch','sequence','sha256','terms'},
    RECALL: {'source','kind','issued','sequence','withdrawn'},
}
SCHEMA = """CREATE TABLE IF NOT EXISTS feed_authorities(
 tenant TEXT, source TEXT, kind TEXT, root TEXT, authority TEXT, receipt TEXT, recall TEXT,
 PRIMARY KEY(tenant,source))"""
BANS = """CREATE TABLE IF NOT EXISTS feed_recalls(
 tenant TEXT, kind TEXT, content TEXT, PRIMARY KEY(tenant,kind,content))"""
INVALID_STATUS = ('failed','expired','rotated','recalled','clock_error')


def issue(key, domain, source, kind, **fields):
    """Producer-side helper. Only keys held by the caller are used to sign metadata."""
    from .publisher import public, sign
    data = dict(source=identifier(source), kind=kind, **fields)
    data.setdefault('issued', stamp(utcnow()))
    packet = dict(data=data, signature=sign(key,domain,data))
    _check(packet,domain,source,kind,public(key))
    return packet


def manifest(key, source, kind, raw, *, epoch, sequence, terms, expires):
    return issue(key, UPDATE, source, kind, epoch=epoch, sequence=sequence, sha256=digest(raw),
                 terms=terms, expires=expires)


def _hex(value, size=64):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{%d}' % size, value):
        raise Invalid('Expected canonical hexadecimal key, digest or signature.')
    return value


def _check(packet, domain, source, kind, key):
    from .publisher import verify
    if domain not in SCHEMAS:
        raise Invalid('Unsupported signing purpose.')
    _shape(packet, {'data','signature'})
    data = packet['data']
    _shape(data, SCHEMAS[domain])
    if data['source'] != source or data['kind'] != kind:
        raise Invalid('Signed packet does not match this source and adapter.')
    for name in ('epoch','sequence'):
        if name in data and (type(data[name]) is not int or not 0 < data[name] < 2**63):
            raise Invalid('Invalid signed sequence or epoch.')
    for name in ('issued','expires'):
        if name in data and not isinstance(data[name], str):
            raise Invalid('Expected UTC times.')
    issued = _utc(data['issued'])
    if domain != RECALL:
        span = _utc(data['expires']) - issued
        if not timedelta() < span <= timedelta(days=366 if domain == AUTHORITY else 7):
            raise Invalid('Invalid validity period for this packet.')
    if domain == UPDATE:
        note(data['terms'])
        _hex(data['sha256'])
    else:
        keys = data['revoked' if domain == AUTHORITY else 'withdrawn']
        if (not isinstance(keys, list) or len(keys) > 1024 or
                len({_hex(k) for k in keys}) != len(keys)):
            raise Invalid('Expected a bounded list of unique fingerprints.')
        if domain == AUTHORITY and (_hex(data['issuer']) == key or data['issuer'] in keys):
            raise Invalid('Choose a separate delegated issuer that has not been revoked.')
    verify(_hex(key), domain, data, _hex(packet['signature'],128))
    return data


def read_packet(path):
    from .advisories import _read
    return parse_packet(_read(path, MAX_PACKET))


def parse_packet(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_PACKET:
        raise Invalid('Signed packet outside the size limit.')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise Invalid('Supply one signed JSON packet with unique keys.') from None


def _installed(db):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='feed_authorities'").fetchone())


def _entry(inv, source):
    if not _installed(inv._db):
        return None
    return inv._db.execute('SELECT * FROM feed_authorities WHERE tenant=? AND source=?',
                           (inv.tenant, source)).fetchone()


def _authority(row):
    if not row:
        raise Invalid('Pin the independently supplied root before importing this feed.')
    return _check(json.loads(row['authority']), AUTHORITY, row['source'], row['kind'], row['root'])


def _recall_list(row):
    if not row['recall']:
        return dict(sequence=0, withdrawn=[])
    return _check(json.loads(row['recall']), RECALL, row['source'], row['kind'], row['root'])


def authorize(inv, source, kind, root, packet):
    from .advisories import KINDS, _exists
    identifier(source)
    if kind not in KINDS:
        raise Invalid('Unknown adapter.')
    with inv._write():
        data = _check(packet, AUTHORITY, source, kind, root)
        now, db = utcnow(), inv._db
        if not _utc(data['issued']) <= now < _utc(data['expires']):
            raise Invalid('Authority is not current.')
        db.execute(SCHEMA)
        db.execute(BANS)
        row = _entry(inv, source)
        if row:
            old = _authority(row)
            revoked = set(old['revoked'])
            if old['issuer'] != data['issuer']:
                revoked.add(old['issuer'])
            if (root != row['root'] or kind != row['kind'] or data['epoch'] <= old['epoch']
                    or not revoked.issubset(data['revoked'])):
                raise Invalid('Pinned root, adapter, epoch or revocations conflict.')
        elif _exists(db) and db.execute('SELECT 1 FROM feed_status WHERE tenant=? AND source=?',
                                        (inv.tenant, source)).fetchone():
            raise Invalid('Use a distinct source for signed updates.')
        db.execute("""INSERT INTO feed_authorities(tenant,source,kind,root,authority) VALUES(?,?,?,?,?)
                   ON CONFLICT(tenant,source) DO UPDATE SET authority=excluded.authority""",
                   (inv.tenant, source, kind, root, json.dumps(packet, sort_keys=True)))
        return dict(source=source, kind=kind, epoch=data['epoch'], expires=data['expires'],
                    issuer=data['issuer'], root=root)


def recall(inv, source, packet, *, preview=False, approval=None):
    """Only the independently pinned root can withdraw content, even after issuer expiry."""
    with inv._write():
        return _merge_recall(inv, identifier(source), packet, utcnow(), preview=preview, approval=approval)


def _merge_recall(inv, source, packet, now, *, preview=False, approval=None, sync=False):
    """Run inside the writer lock. A repeated poll is harmless only for the exact signed list."""
    row = _entry(inv, source)
    _authority(row)
    data = _check(packet, RECALL, source, row['kind'], row['root'])
    old = _recall_list(row)
    if (_utc(data['issued']) > now or data['issued'] < old.get('issued', '') or
            not set(old['withdrawn']).issubset(data['withdrawn'])):
        raise Invalid('Recall must be current and cumulative.')
    if sync and approval is None and data == old:
        return 'unchanged'
    if data['sequence'] <= old['sequence'] or (not sync and not data['withdrawn']):
        raise Invalid('Recall must advance the sequence.')
    token = fingerprint([inv.tenant, row['authority'], row['receipt'], old, packet])
    if preview:
        return dict(source=source, sequence=data['sequence'], targets=data['withdrawn'], approval=token)
    if approval is not None and token != approval:
        raise Invalid('Review the current recall again.')
    inv._db.executemany('INSERT OR IGNORE INTO feed_recalls VALUES(?,?,?)',
                        [(inv.tenant, row['kind'], content) for content in data['withdrawn']])
    inv._db.execute('UPDATE feed_authorities SET recall=? WHERE tenant=? AND source=?',
                    (json.dumps(packet,sort_keys=True), inv.tenant, source))
    if sync:
        return 'updated'
    return dict(source=source, sequence=data['sequence'], withdrawn=len(data['withdrawn']))


def _banned(inv, kind, content):
    return inv._db.execute('SELECT 1 FROM feed_recalls WHERE tenant=? AND kind=? AND content=?',
                           (inv.tenant, kind, content)).fetchone() is not None


def _receipt(inv, row):
    if not row['receipt']:
        return None
    try:
        envelope = json.loads(row['receipt'])
        _shape(envelope, {'packet','content','revision','checked','stored','mac'})
        mac = _hex(envelope.pop('mac'))
    except (ValueError, RecursionError):
        raise Invalid('Invalid signed feed receipt.') from None
    expected = inv._mac(row['source'], 'signed-feed-v1', fingerprint(envelope))
    if not hmac.compare_digest(mac, expected):
        raise Invalid('Signed feed acceptance record failed verification.')
    return envelope


def prepare(inv, source, kind, packet, sha, content, revision, now):
    """Called under the feed writer's lock, before either revision or receipt can advance."""
    row = _entry(inv, source)
    if _installed(inv._db) and _banned(inv, kind, content):
        raise Invalid('This feed content was recalled.')
    if packet is None:
        if row:
            raise Invalid('A pinned source requires a signed update.')
        return None
    authority = _authority(row)
    data = _check(packet, UPDATE, source, kind, authority['issuer'])
    previous = _receipt(inv, row)
    if (row['kind'] != kind or data['epoch'] != authority['epoch'] or sha != data['sha256']
            or not _utc(authority['issued']) <= _utc(data['issued']) <= now < _utc(data['expires'])
            or _utc(data['expires']) > _utc(authority['expires'])
            or previous and (data['sequence'] <= previous['packet']['data']['sequence']
                             or data['issued'] < previous['packet']['data']['issued'])):
        raise Invalid('Stale, out-of-order, expired or mismatched feed update.')
    info = dict(tenant=inv.tenant, source=source, kind=kind, epoch=data['epoch'],
                sequence=data['sequence'], terms=data['terms'], issuer=authority['issuer'],
                issued=data['issued'], expires=data['expires'], sha256=sha, content=content,
                current_revision=revision or 0, previous_sequence=previous['packet']['data']['sequence'] if previous else 0)
    return dict(info, approval=fingerprint([info,row['root'],packet]))


def accept(inv, source, packet, content, revision, checked, stored):
    envelope = dict(packet=packet, content=content, revision=revision, checked=checked, stored=stored)
    mac = inv._mac(source, 'signed-feed-v1', fingerprint(envelope))
    inv._db.execute('UPDATE feed_authorities SET receipt=? WHERE tenant=? AND source=?',
                    (json.dumps(dict(envelope,mac=mac),sort_keys=True),inv.tenant,source))


def update(inv, source, packet, raw, *, approval=None):
    from .advisories import _update
    inv.require(admin=True)
    _shape(packet, {'data','signature'})
    _shape(packet['data'], SCHEMAS[UPDATE])
    if approval is not None:
        _hex(approval)
    return _update(inv,source,packet['data']['kind'],packet['data']['terms'],lambda:raw,
                   signed=packet,approval=approval)


def _summary(inv, row, now):
    authority = _authority(row)
    receipt = _receipt(inv,row)
    info = dict(source=row['source'], kind=row['kind'], epoch=authority['epoch'],
                authority_expires=authority['expires'], state='awaiting', sequence=0,
                issuer=authority['issuer'], recall_sequence=_recall_list(row)['sequence'])
    if receipt:
        data = receipt['packet']['data']
        info.update(sequence=data['sequence'], revision=receipt['revision'], expires=data['expires'],
                    issued=data['issued'], content=receipt['content'], stored=receipt['stored'], sha256=data['sha256'])
        if _banned(inv,row['kind'],receipt['content']):
            return dict(info,state='recalled')
        if data['epoch'] != authority['epoch']:
            return dict(info,state='rotated')
        _check(receipt['packet'], UPDATE, row['source'], row['kind'], authority['issuer'])
        info['state'] = 'current'
    if now < _utc(authority['issued']) or receipt and now < _utc(info['issued']):
        info['state'] = 'clock_error'
    elif now >= _utc(authority['expires']) or receipt and now >= _utc(info['expires']):
        info['state'] = 'expired'
    return info


def status(inv, now=None):
    inv.require()
    if not _installed(inv._db):
        return []
    rows = inv._db.execute('SELECT * FROM feed_authorities WHERE tenant=? ORDER BY source', (inv.tenant,))
    now = now or utcnow()
    from .recall_sync import checks
    results = checks(inv, now)
    return [dict(_summary(inv, row, now), sync=results.get(row['source'])) for row in rows]


def content_id(kind, records):
    return fingerprint([kind, records])


def annotate(inv, items, now):
    """Quarantine recalled data in live views while retaining prior signed history."""
    if not _installed(inv._db):
        return
    signed = {s['source']:s for s in status(inv,now)}
    banned = {row[0] for row in inv._db.execute(
        'SELECT content FROM feed_recalls WHERE tenant=?',(inv.tenant,))}
    for item in items:
        info = signed.get(item['source'])
        content = content_id(item['kind'],item['records']) if info or banned else None
        if info:
            if (item['revision'] != info.get('revision') or item['sha256'] != info.get('sha256')
                    or info['stored'] != content):
                raise Invalid('Feed status does not match the accepted revision.')
            item['verification'] = info
            if info['state'] != 'current':
                item['status'] = info['state']
        if content in banned:
            item['status'] = 'recalled'
        if item['status'] == 'recalled':
            item['records'] = {}


def require_current(inv, binding, now):
    """A live trial may only rely on the signed revisions reviewed for that trial."""
    for name, proof in binding.get('signed_inputs',{}).items():
        row = _entry(inv,name)
        if not row:
            raise Invalid('Missing signed feed authority.')
        evidence = _summary(inv,row,now)
        if evidence['state'] != 'current' or proof != reference(evidence):
            raise Invalid('Refresh the signed evidence and repeat the local review.')


def reference(info):
    return {k:info[k] for k in ('epoch','sequence','content','expires')}
