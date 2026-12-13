"""Associate advisory leads with time-matched, retained metadata. Never infer compromise."""
import json
from collections import Counter

from .advisories import feeds, groups
from .profile import FRESHNESS, Invalid, _utc
from .store import stamp, utcnow


def assess(record, when, advisory):
    if not record or not record['approved_sha256'] or _utc(record['saved_at']) > when:
        return 'Missing approved inventory for this time', []
    if advisory['conflict']:
        return 'Sources disagree on versions or withdrawal', []
    claims = [c for c in advisory['claims'] if c['kind'] == 'osv' and not c['withdrawn']]
    if not claims:
        return 'No active vendor record', []
    profile = record['profile']
    evidence = []
    for obs in profile['observations']:
        if 'package' not in obs:
            continue
        for claim in claims:
            for package in claim['packages']:
                if (obs['ecosystem'], obs['package']) != (package['ecosystem'], package['name']):
                    continue
                age = when - _utc(obs['observed_at'])
                if age.total_seconds() < 0 or age > FRESHNESS:
                    return 'Version evidence missing at the relevant time', []
                if any((x['instance'], x['component']) == (obs['instance'], obs['component']) and
                       (x['build'], x.get('package'), x.get('ecosystem')) !=
                       (obs['build'], obs['package'], obs['ecosystem']) for x in profile['observations']):
                    return 'Inventory sources disagree', []
                if obs['source'] != profile.get('version_source'):
                    continue
                if obs['build'] in package['versions']:
                    evidence.append(dict(obs, advisory=claim['id'], feed=claim['source']))
    if evidence:
        return 'Exact package, ecosystem and build listed by vendor', evidence
    return 'No exact affected build established. Ranges and backports need review', []


def review(inventory, service, identifier):
    current = inventory.show(service)
    sources = feeds(inventory)
    match = next((g for g in groups(sources) if identifier in g['identifiers']), None)
    if not match:
        raise Invalid('Advisory not present in the current snapshots.')
    limit = max(c['event_limit'] for c in match['claims'])
    now = utcnow()
    reason, evidence = assess(current, now, match)
    rows = inventory._db.execute("""SELECT id,at,metadata FROM events
        WHERE tenant=? AND service=? AND kind='request' ORDER BY id DESC LIMIT 1000""",
        (inventory.tenant, service)).fetchall()
    profiles = {current['revision']: current}
    missing = Counter()
    first, count, earlier = None, 0, 0
    if len(rows) == 1000:
        missing['Retention limit reached'] += 1
    if not rows:
        missing['No retained request evidence'] += 1
    for row in reversed(rows):
        data = json.loads(row['metadata'])
        missing['Lost events'] += data.get('lost_events', 0)
        if row['id'] > limit:
            continue
        earlier += 1
        if data.get('gaps') or data.get('inspection') != 'metadata_only':
            missing['Incomplete inspection'] += 1
            continue
        if not all(data.get(k) for k in ('method', 'route', 'profile_revision', 'status')):
            missing['Missing request metadata'] += 1
            continue
        revision = data['profile_revision']
        if type(revision) is not int:
            missing['Missing inventory revision'] += 1
            continue
        if revision not in profiles:
            try:
                profiles[revision] = inventory.show(service, revision)
            except Invalid:
                profiles[revision] = None
        issue, matched = assess(profiles[revision], _utc(row['at']), match)
        if not matched:
            missing[issue] += 1
            continue
        count += 1
        if first is None or row['at'] < first['at']:
            first = dict(at=row['at'], method=data['method'], route=data['route'],
                         profile_revision=revision, versions=matched)
    paths = current['profile']['listeners']
    gaps = sum(item['via'] != 'gateway' or not item.get('check') for item in paths)
    if gaps or not paths:
        missing['Unverified or alternate listener paths'] = gaps or 1
    involved = {c['source'] for c in match['claims']}
    state = [dict(source=f['source'], kind=f['kind'], status=f['status'], revision=f['revision'],
                  issued=f['issued'], received=f['received'], checked=f['checked'],
                  age_seconds=f['received_age_seconds'], terms=f['terms'], sha256=f['sha256'])
             for f in sources if f['source'] in involved]
    return dict(tenant=inventory.tenant, service=service, id=match['id'], identifiers=match['identifiers'],
                as_of=stamp(now), sources=state, conflict=match['conflict'],
                exploitation='KEV listed' if match['listed'] else 'unknown',
                severity='unknown', likelihood='unknown', policy=current['profile']['mode'],
                version='listed build' if evidence else 'unknown', reason=reason, evidence=evidence,
                mitigation='unverified', investigation='review needed' if count else 'unknown',
                patch='unverified', retained=len(rows), reviewed=earlier, leads=count, earliest=first,
                gaps={k: n for k, n in missing.items() if n},
                conclusion='Requests on a listed build are investigation leads. Exploitation and compromise remain unconfirmed.')
