"""Local, operator-selected KEV, EPSS and vendor OSV snapshots. No network or rule changes."""
import hashlib
import json
import os
import re
import stat
import time
from datetime import date, datetime, timezone

from . import offline
from .profile import Invalid, _unique, _utc, identifier, note
from .store import stamp, utcnow
from .versions import check_range

MAX_BYTES = 16 * 1024 * 1024
KINDS = ('kev', 'osv', 'epss')
REVISIONS = """CREATE TABLE IF NOT EXISTS feed_revisions (
 tenant TEXT NOT NULL REFERENCES workspace(tenant), source TEXT NOT NULL,
 revision INTEGER NOT NULL, kind TEXT NOT NULL, author TEXT NOT NULL, terms TEXT NOT NULL,
 received TEXT NOT NULL, issued TEXT NOT NULL, event_limit INTEGER NOT NULL, sha256 TEXT NOT NULL, records TEXT NOT NULL,
 PRIMARY KEY(tenant,source,revision))"""
STATUS = """CREATE TABLE IF NOT EXISTS feed_status (
 tenant TEXT NOT NULL REFERENCES workspace(tenant), source TEXT NOT NULL, kind TEXT NOT NULL,
 revision INTEGER, checked TEXT NOT NULL, succeeded TEXT, status TEXT NOT NULL,
 PRIMARY KEY(tenant,source))"""


def _timestamp(value, now):
    if not isinstance(value, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})', value):
        raise Invalid('Invalid release timestamp.')
    when = datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)
    if when > now:
        raise Invalid('Release date is in the future.')
    return when.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}', value):
        raise Invalid('Invalid advisory identifier.')
    return value


def _items(value, limit=10000):
    if not isinstance(value, list) or len(value) > limit:
        raise Invalid('Invalid feed collection.')
    return value


def _kev(data, now):
    released = _timestamp(data['dateReleased'], now)
    version = note(data['catalogVersion'])
    entries = _items(data['vulnerabilities'])
    if type(data['count']) is not int or data['count'] != len(entries):
        raise Invalid('Invalid KEV count.')
    for row in entries:
        key = row['cveID']
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', _id(key)):
            raise Invalid('Invalid CVE.')
        if date.fromisoformat(row['dateAdded']) > date.fromisoformat(released[:10]):
            raise Invalid('Invalid catalog date.')
        date.fromisoformat(row['dueDate'])
        for field in ('shortDescription', 'requiredAction'):
            if not isinstance(row[field], str) or not row[field].strip():
                raise Invalid('Incomplete catalog entry.')
        yield dict(id=key, aliases=[], modified=released, withdrawn=None, catalog=version,
                   added=row['dateAdded'], vendor=note(row['vendorProject']), product=note(row['product']),
                   title=note(row['vulnerabilityName']), packages=[])


def _epss(data, now):
    rows = _items(data['data'])
    if (data['status'] != 'OK' or type(data['total']) is not int or data['total'] != len(rows)
            or data.get('offset', 0) != 0):
        raise Invalid('Expected a complete EPSS response.')
    for row in rows:
        key, value = _id(row['cve']), row['epss']
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', key):
            raise Invalid('Invalid CVE.')
        if type(value) not in (str, float, int) or not re.fullmatch(r'(?:0(?:\.[0-9]{1,16})?|1(?:\.0+)?)', str(value)):
            raise Invalid('Invalid EPSS probability.')
        day = date.fromisoformat(row['date'])
        released = _timestamp(day.isoformat() + 'T00:00:00Z', now)
        yield dict(id=key, aliases=[], modified=released, withdrawn=None, probability=float(value),
                   packages=[], title=key)


def _osv(data, now):
    for row in _items(data if isinstance(data, list) else [data]):
        key = _id(row['id'])
        modified = _timestamp(row['modified'], now)
        withdrawn = _timestamp(row['withdrawn'], now) if 'withdrawn' in row else None
        if withdrawn and withdrawn > modified:
            raise Invalid('Invalid withdrawal date.')
        aliases = sorted({_id(x) for x in _items(row.get('aliases', []), 128)} - {key})
        packages = []
        for item in _items(row.get('affected', []), 256):
            pkg = item['package']
            versions = [note(v) for v in _items(item.get('versions', []))]
            ranges = _items(item.get('ranges', []), 256)
            if not versions and not ranges:
                raise Invalid('Incomplete version evidence.')
            normalized = []
            for interval in ranges:
                if interval['type'] not in ('SEMVER', 'ECOSYSTEM', 'GIT') or not _items(interval['events']):
                    raise Invalid('Invalid version range.')
                for event in interval['events']:
                    if (not isinstance(event, dict) or len(event) != 1 or
                            not set(event) <= {'introduced', 'fixed', 'limit', 'last_affected'}):
                        raise Invalid('Invalid version event.')
                    note(next(iter(event.values())))
                if interval['type'] == 'SEMVER':
                    check_range(interval['events'])
                normalized.append(dict(type=interval['type'], events=interval['events']))
            backports = []
            for b in _items(item.get('database_specific', {}).get('pr0tect_backports', []), 128):
                backports.append(dict(build=note(b['build']), reference=note(b['reference'])))
            packages.append(dict(name=note(pkg['name']), ecosystem=note(pkg['ecosystem']),
                                 versions=sorted(set(versions)), has_ranges=bool(ranges),
                                 ranges=normalized, backports=backports))
        label = row.get('database_specific', {}).get('severity')
        severity = (label.upper() if isinstance(label, str) and
                    label.upper() in ('LOW', 'MEDIUM', 'MODERATE', 'HIGH', 'CRITICAL') else None)
        yield dict(id=key, aliases=aliases, modified=modified, withdrawn=withdrawn,
                   title=note(row.get('summary', key)), packages=packages, severity=severity)


def _invalid_constant(value):
    raise Invalid("Unexpected JSON constant.")


def parse(kind, raw, now):
    if kind not in KINDS or not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise Invalid('Unknown adapter or snapshot outside the size limit.')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                          parse_constant=_invalid_constant)
        records = {}
        adapter = {'kev': _kev, 'osv': _osv, 'epss': _epss}[kind]
        for row in adapter(data, now):
            if row['id'] in records:
                raise Invalid('Duplicate advisory.')
            records[row['id']] = row
        if not records:
            raise Invalid('Empty feed.')
        return records
    except (KeyError, TypeError, ValueError, RecursionError, AttributeError, OverflowError):
        raise Invalid('Snapshot rejected. Check format, identifiers, count and release dates.') from None


def _read(path, limit=MAX_BYTES):
    flags = os.O_RDONLY
    if os.name == 'nt':
        # Windows has no O_NOFOLLOW. Reject reparse points and verify the
        # identity of the open file before reading any bytes.
        selected = os.stat(path, follow_symlinks=False)
        if (not stat.S_ISREG(selected.st_mode) or
                selected.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise Invalid('Expected a plain snapshot file.')
        flags |= os.O_BINARY
    else:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if os.name == 'nt' and not os.path.samestat(selected, info):
            raise Invalid('The snapshot changed while opening.')
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise Invalid('Supply a regular file within the input size limit.')
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise Invalid('The input exceeds its size limit.')
        return raw


def _validate_update(kind, before, after):
    for key, old in before.items():
        new = after.get(key)
        if new is None:
            if kind == 'osv':
                raise Invalid('Missing prior advisory. Include explicit vendor withdrawals.')
            continue
        if new['withdrawn'] and not new['aliases']:
            # A withdrawal can omit its former aliases. Keep the link to the affected catalog.
            new['aliases'] = old['aliases']
        if kind == 'osv' and 'severity' not in old:
            # Legacy snapshots retained only whether ranges existed.
            old = dict(old, severity=None, packages=[
                dict(p, ranges=[], backports=[], versions=sorted(set(p['versions']))) for p in old['packages']])
        if new['modified'] < old['modified'] or (new['modified'] == old['modified'] and new != old):
            raise Invalid('Older or inconsistent advisory revision.')


def refresh(inventory, source, kind, terms, path):
    return _update(inventory, source, kind, terms, lambda: _read(path))


def ingest(inventory, source, kind, terms, data):
    """Accept administrator-supplied bytes through the same bounded validation path."""
    return _update(inventory, source, kind, terms, lambda: data)


def _update(inventory, source, kind, terms, read, *, signed=None, approval=None):
    inventory.require(admin=True)
    identifier(source)
    note(terms)
    if kind not in KINDS:
        raise Invalid('Unknown adapter.')
    error = None
    try:
        raw = read()
        records = parse(kind, raw, utcnow())
        sha = hashlib.sha256(raw).hexdigest()
        issued = max(row['modified'] for row in records.values())
    except OSError:
        error = Invalid('Unable to read the selected snapshot.')
    except Invalid as exc:
        error = exc
    tenant, db = inventory.tenant, inventory._db
    with inventory._write():
        # Signed previews perform no writes, including schema creation.
        preview = signed is not None and approval is None
        if not preview:
            db.execute(REVISIONS)
            db.execute(STATUS)
        status = db.execute('SELECT * FROM feed_status WHERE tenant=? AND source=?',
                            (tenant, source)).fetchone() if _exists(db) else None
        if status and kind != status['kind']:
            raise Invalid('This source is already assigned to a different adapter.')
        revision = status['revision'] if status else None
        previous = db.execute('SELECT * FROM feed_revisions WHERE tenant=? AND source=? AND revision=?',
                              (tenant, source, revision)).fetchone() if revision else None
        checked = stamp(utcnow())
        content = offline.content_id(kind, records) if not error and offline._installed(db) else None
        if previous and not error and sha != previous['sha256']:
            try:
                if kind == 'kev' and issued <= previous['issued']:
                    raise Invalid('The changed catalog must have a newer release date.')
                _validate_update(kind, json.loads(previous['records']), records)
            except Invalid as exc:
                error = exc
        if error and signed is not None:
            raise error
        proof = offline.prepare(inventory, source, kind, signed, None if error else sha,
                                content, revision, utcnow())
        if proof:
            if preview:
                return dict(proof, records=len(records), applied=False)
            if approval != proof['approval']:
                raise Invalid('Preview the exact signed update in this workspace first.')
        if error:
            result = 'failed'
            succeeded = status['succeeded'] if status else None
        else:
            succeeded = checked
            if (previous and sha == previous['sha256'] and terms == previous['terms']
                    and (kind != 'osv' or all('severity' in r for r in json.loads(previous['records']).values()))):
                result = 'unchanged'
                records = json.loads(previous['records'])
            else:
                result = 'updated'
                revision = (revision or 0) + 1
                event_limit = db.execute('SELECT coalesce(max(id),0) FROM events WHERE tenant=?',
                                         (tenant,)).fetchone()[0]
                db.execute('INSERT INTO feed_revisions VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                           (tenant, source, revision, kind, inventory.user, terms, checked,
                            issued, event_limit, sha, json.dumps(records, sort_keys=True)))
        if proof:
            offline.accept(inventory, source, signed, content, revision, checked, offline.content_id(kind, records))
        db.execute('INSERT OR REPLACE INTO feed_status VALUES(?,?,?,?,?,?,?)',
                   (tenant, source, kind, revision, checked, succeeded, result))
    if error:
        raise error
    return dict(source=source, kind=kind, status=result, revision=revision, sha256=sha,
                checked=checked, records=len(records))


def watch(inventory, source, kind, terms, path, *, emit=print):
    """Refresh a single local snapshot hourly until interrupted or the operator is disabled."""
    while True:
        inventory.require(admin=True)
        try:
            outcome = refresh(inventory, source, kind, terms, path)
        except Invalid as exc:
            inventory.require(admin=True)
            outcome = dict(source=source, status='failed', reason=str(exc))
        emit(json.dumps(outcome))
        time.sleep(3600)


def _exists(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='feed_status'").fetchone()


def history(inventory, source, revision=None):
    inventory.require()
    db = inventory._db
    identifier(source)
    if _exists(db):
        if revision is None:
            return [dict(r) for r in db.execute("""SELECT source,revision,kind,author,terms,received,
                      issued,sha256 FROM feed_revisions WHERE tenant=? AND source=? ORDER BY revision DESC""",
                      (inventory.tenant, source))]
        if type(revision) is int and 0 < revision < 2**63:
            row = db.execute('SELECT * FROM feed_revisions WHERE tenant=? AND source=? AND revision=?',
                             (inventory.tenant, source, revision)).fetchone()
            if row:
                return dict(row, records=json.loads(row['records']))
    raise Invalid('No matching advisory history.')


def feeds(inventory):
    inventory.require()
    db, now = inventory._db, utcnow()
    if not _exists(db):
        return []
    rows = db.execute("""SELECT s.*, r.issued,r.sha256,r.terms,r.received,r.event_limit,r.records FROM feed_status s
                       LEFT JOIN feed_revisions r USING(tenant,source,revision)
                       WHERE s.tenant=? ORDER BY s.source""", (inventory.tenant,))
    result = []
    for row in rows:
        item = dict(row)
        item['records'] = json.loads(item['records'] or '{}')
        for key in ('received', 'succeeded'):
            item[key + '_age_seconds'] = (max(0, int((now - _utc(item[key])).total_seconds()))
                                         if item[key] else None)
        result.append(item)
    offline.annotate(inventory,result,now)
    return result


def groups(snapshots):
    """Join exact identifier/alias sets transitively. Keep each source's own claim."""
    links, claims = {}, []

    def root(key):
        links.setdefault(key, key)
        while key != links[key]:
            links[key] = links[links[key]]
            key = links[key]
        return key

    for feed in snapshots:
        for row in feed['records'].values():
            key = root(row['id'])
            for alias in row['aliases']:
                links[root(alias)] = key
            claim = dict(row, source=feed['source'], revision=feed['revision'],
                         kind=feed['kind'], received=feed.get('received'), event_limit=feed['event_limit'])
            if feed.get('verification'):
                claim['verification_state'] = feed['verification']['state']
            claims.append(claim)
    joined = {}
    for claim in claims:
        joined.setdefault(root(claim['id']), []).append(claim)
    for bundle in joined.values():
        ids = sorted({k for c in bundle for k in [c['id'], *c['aliases']]})
        vendors = [c for c in bundle if c['kind'] == 'osv']
        versions = {}
        for claim in vendors:
            by_package = {}
            for pkg in claim['packages']:
                key = (pkg['ecosystem'], pkg['name'])
                by_package.setdefault(key, set()).add(json.dumps(pkg, sort_keys=True))
            for key, definitions in by_package.items():
                versions.setdefault(key, set()).add(frozenset(definitions))
        conflict = (len({bool(c['withdrawn']) for c in vendors}) > 1 or
                    any(len(evidence) > 1 for evidence in versions.values()))
        yield dict(id=next((k for k in ids if k.startswith('CVE-')), ids[0]),
                   identifiers=ids, conflict=conflict, claims=bundle,
                   listed=any(c['kind'] == 'kev' for c in bundle))


def catalog(inventory):
    snapshots = feeds(inventory)
    entries = [dict(id=g['id'], identifiers=g['identifiers'], listed=g['listed'],
                    conflict=g['conflict'], sources=sorted({c['source'] for c in g['claims']}),
                    withdrawals=[c['id'] for c in g['claims'] if c['withdrawn']])
               for g in groups(snapshots)]
    for item in snapshots:
        item['count'] = len(item.pop('records'))
        item.pop('event_limit')
    return dict(tenant=inventory.tenant, feeds=snapshots, advisories=entries)
