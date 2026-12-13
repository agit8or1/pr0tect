"""Associate advisory leads with time-matched, retained metadata. Never infer compromise."""
import json
from collections import Counter

from .advisories import feeds, groups
from .profile import Invalid, _utc
from .versions import assess
from .store import stamp, utcnow


def signals(match, now):
    labels, scores, evidence = set(), set(), []
    for claim in match['claims']:
        if claim['withdrawn']:
            continue
        source = dict(source=claim['source'], id=claim['id'], revision=claim['revision'],
                      at=claim['modified'])
        if claim['kind'] == 'epss':
            age = (now.date() - _utc(claim['modified'][:19] + 'Z').date()).days
            fresh = 0 <= age <= 7
            evidence.append(dict(source, signal='EPSS', value=claim['probability'], fresh=fresh))
            if fresh:
                scores.add(claim['probability'])
        if claim.get('severity'):
            labels.add(claim['severity'])
            evidence.append(dict(source, signal='Vendor severity', value=claim['severity']))
    severity = next(iter(labels)) if len(labels) == 1 else 'conflicting' if labels else 'unknown'
    likelihood = (f'{next(iter(scores)):.2%} · 30 days' if len(scores) == 1 else
                  'conflicting' if scores else 'unknown')
    return dict(severity=severity, likelihood=likelihood, signals=evidence)


def review(inventory, service, identifier):
    current = inventory.show(service)
    sources = feeds(inventory)
    match = next((g for g in groups(sources) if identifier in g['identifiers']), None)
    if not match:
        raise Invalid('Advisory not present in the current snapshots.')
    limit = max((c['event_limit'] for c in match['claims'] if c['kind'] != 'epss'), default=0)
    now = utcnow()
    version_status, reason, decisions = assess(current, now, match)
    evidence = [d for d in decisions if d['status'] == 'affected']
    rows = inventory._db.execute("""SELECT id,at,metadata FROM events
        WHERE tenant=? AND service=? AND kind='request' ORDER BY id DESC LIMIT 1000""",
        (inventory.tenant, service)).fetchall()
    profiles = {current['revision']: current}
    missing = Counter()
    first, count, earlier, unaffected = None, 0, 0, 0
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
        status, issue, instances = assess(profiles[revision], _utc(row['at']), match)
        if status == 'unaffected':
            unaffected += 1
            continue
        if status == 'unknown':
            missing[issue] += 1
            continue
        count += 1
        if first is None or row['at'] < first['at']:
            first = dict(at=row['at'], method=data['method'], route=data['route'],
                         profile_revision=revision, versions=[d for d in instances if d['status'] == 'affected'])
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
                **signals(match, now), policy=current['profile']['mode'],
                instances=decisions, version_status=version_status, unaffected=unaffected,
                version='listed build' if evidence else version_status, reason=reason, evidence=evidence,
                mitigation='unverified', investigation='review needed' if count else 'unknown',
                patch='unverified', retained=len(rows), reviewed=earlier, leads=count, earliest=first,
                gaps={k: n for k, n in missing.items() if n},
                conclusion='Requests on a listed build are investigation leads. Exploitation and compromise remain unconfirmed.')
