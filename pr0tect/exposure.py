"""Associate advisory leads with time-matched, retained metadata. Never infer compromise."""
import json
from collections import Counter

from .advisories import feeds, groups
from . import offline, reviews
from .coverage import evaluate, fingerprint, scope_for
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
            fresh = 0 <= age <= 7 and claim.get('verification_state', 'current') == 'current'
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


RETAINED = ('method', 'route', 'status', 'profile_revision')
DISCARDED = ('body', 'headers', 'query', 'client_address')
GAP_TYPES = ('offline', 'retention', 'write-failure', 'missing-inventory')


def _window(start, end, now):
    if start is None and end is None:
        return
    if (not isinstance(start, str) or not isinstance(end, str)
            or not _utc(start) < _utc(end) <= now):
        raise Invalid('Select a complete, ordered UTC window ending no later than now.')


def record_gap(inventory, service, start, end, reason):
    inventory.require(admin=True)
    inventory.show(service)
    _window(start, end, utcnow())
    if not start or reason not in GAP_TYPES:
        raise Invalid('Supply the interval and a supported collection gap reason.')
    gap = dict(start=start, end=end, reason=reason, reported_by=inventory.user)
    with inventory._write():
        inventory._event(service, 'collection_gap', gap)
    return gap


def _collection_gaps(inventory, service, start, end):
    rows = inventory._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                         AND kind='collection_gap' ORDER BY id DESC""", (inventory.tenant, service))
    gaps = []
    for row in rows:
        gap = json.loads(row[0])
        if (not start or gap['end'] > start) and gap['start'] < end:
            gaps.append(gap)
            if len(gaps) > 100:
                break
    return gaps


def _activity(inventory, current, match, start, end, required):
    """Bound the search by service, feed transaction and optional half-open UTC window."""
    claims = [c for c in match['claims'] if c['kind'] != 'epss']
    limit = max((c['event_limit'] for c in claims), default=0)
    cutoff = max((c['received'] for c in claims), default=None)
    service = current['profile']['service']
    rows = inventory._db.execute("""SELECT id,at,metadata FROM events WHERE tenant=? AND service=?
        AND kind='request' ORDER BY id DESC LIMIT 1000""", (inventory.tenant, service)).fetchall()
    profiles = {current['revision']: current}
    missing = Counter()
    unavailable = sorted(set(required).difference(RETAINED))
    first, last, count, unaffected = None, None, 0, 0
    if len(rows) == 1000:
        missing['Retention limit reached'] = 1
    before = [r for r in reversed(rows) if r['id'] <= limit]
    selected = [r for r in before if not start or start <= r['at'] < end]
    if not selected:
        missing['No retained request evidence'] = 1
    if start and (not before or start < before[0]['at']):
        missing['Requested start precedes retained evidence'] = 1
    if end and (not cutoff or end > cutoff):
        missing['Requested end exceeds advisory import'] = 1
    if unavailable:
        missing['Required fields were never retained'] = len(unavailable)
    gap_end = min(end, cutoff) if end and cutoff else cutoff
    intervals = (_collection_gaps(inventory, service, start, gap_end)
                 if gap_end and (not start or start < gap_end) else [])
    if intervals:
        missing['Recorded collection intervals'] = len(intervals)
    if len(intervals) > 100:
        missing['Collection interval list truncated'] = 1
    fields = Counter()
    for row in selected:
        data = json.loads(row['metadata'])
        missing['Lost events'] += data.get('lost_events', 0)
        absent = [k for k in RETAINED if not data.get(k)]
        fields.update(absent)
        if data.get('gaps') or data.get('inspection') not in ('metadata_only', 'json_contract'):
            missing['Incomplete inspection'] += 1
            continue
        if absent:
            missing['Missing request metadata'] += 1
            continue
        if unavailable:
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
        if any(d['status'] == 'unknown' for d in instances):
            missing['Unresolved replica or component'] += 1
        event = dict(at=row['at'], method=data['method'], route=data['route'], status=data['status'],
                     profile_revision=revision, policy_revision=data.get('policy_revision'),
                     versions=[d for d in instances if d['status'] == 'affected'])
        if first is None or event['at'] < first['at']:
            first = event
        if last is None or event['at'] >= last['at']:
            last = event
    paths = current['profile']['listeners']
    gaps = sum(item['via'] != 'gateway' or not item.get('check') for item in paths)
    if gaps or not paths:
        missing['Unverified or alternate listener paths'] = gaps or 1
    window = dict(start=start, end=end, imported_at=cutoff,
                  retained_start=before[0]['at'] if before else None,
                  retained_end=before[-1]['at'] if before else None,
                  first_checked=selected[0]['at'] if selected else None,
                  last_checked=selected[-1]['at'] if selected else None,
                  required=sorted(set(required)), unavailable=unavailable, missing_fields=dict(fields),
                  intervals=intervals[:100])
    return dict(retained=len(rows), reviewed=len(selected), leads=count, unaffected=unaffected,
                unknown=len(selected) - count - unaffected, earliest=first, latest=last, window=window,
                gaps={k: n for k, n in missing.items() if n})


def _snapshot(inventory, service, identifier, start, end, required):
    current = inventory.show(service)
    sources = feeds(inventory)
    match = next((g for g in groups(sources) if identifier in g['identifiers']), None)
    if not match:
        raise Invalid('Advisory not present in the current snapshots.')
    now = utcnow()
    _window(start, end, now)
    if any(k not in RETAINED + DISCARDED for k in required):
        raise Invalid('Unknown required metadata field.')
    version_status, reason, instances = assess(current, now, match)
    evidence = [d for d in instances if d['status'] == 'affected']
    activity = _activity(inventory, current, match, start, end, required)
    involved = {c['source'] for c in match['claims']}
    state = [dict(source=f['source'], kind=f['kind'], status=f['status'], revision=f['revision'],
                  issued=f['issued'], received=f['received'], checked=f['checked'],
                  age_seconds=f['received_age_seconds'], terms=f['terms'], sha256=f['sha256'],
                  verification=f.get('verification'))
             for f in sources if f['source'] in involved]
    policy = None
    if inventory._db.execute('SELECT 1 FROM policies WHERE tenant=? AND service=? LIMIT 1',
                             (inventory.tenant, service)).fetchone():
        policy = inventory.show(service, policy=True)
    identity = fingerprint([match['id'], [(f['source'], f['revision'], f['sha256'])
                                          for f in state if f['kind'] != 'epss']])
    inputs = {f['source']:offline.reference(f['verification']) for f in state
              if f['verification'] and f['kind'] != 'epss'}
    scope = scope_for(current, policy, identity, signed_inputs=inputs)
    # No trusted enforcement probes exist in this build. Policy configuration alone grants no credit.
    coverage = evaluate(scope, now)
    as_of = stamp(now)
    decisions = dict(
        version=dict(status=version_status, at=as_of, reason=reason),
        policy=dict(status=scope['mode'], at=scope['policy_at'],
                    reason='Configured policy revision' if policy else 'Declared service mode only'),
        mitigation=dict(status=coverage['status'], at=as_of, reason=coverage['reason']),
        investigation=dict(status='review needed' if activity['leads'] else 'unknown', at=as_of,
                           reason='Earlier activity needs independent review' if activity['leads']
                           else 'No qualifying lead established in retained evidence'),
        patch=dict(status='unverified', at=as_of, reason='No independently verified patch and restart evidence'))
    return dict(tenant=inventory.tenant, service=service, id=match['id'], identifiers=match['identifiers'],
                profile_revision=current['revision'], as_of=as_of, sources=state, conflict=match['conflict'],
                withdrawals=[c['id'] for c in match['claims'] if c['withdrawn']],
                exploitation='KEV listed' if match['listed'] else 'unknown',
                **signals(match, now), policy=scope['mode'], coverage=coverage, decisions=decisions,
                instances=instances, version_status=version_status, **activity,
                version='listed build' if evidence else version_status, reason=reason, evidence=evidence,
                mitigation=coverage['status'], investigation=decisions['investigation']['status'],
                patch=decisions['patch']['status'],
                conclusion='Requests on a listed build are investigation leads. Exploitation and compromise remain unconfirmed.')


def review(inventory, service, identifier, *, start=None, end=None, required=(), save=False):
    inventory.require(admin=save)
    # Read one consistent view even if a separate worker commits a new feed mid-review.
    with inventory._db:
        inventory._db.execute('BEGIN')
        report = _snapshot(inventory, service, identifier, start, end, required)
    return reviews.save(inventory, report) if save else report
