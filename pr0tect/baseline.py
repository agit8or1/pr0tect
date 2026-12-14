"""Preview, compare and explicitly approve tenant-local activity baselines."""
import json
from collections import Counter

from .profile import Invalid, _utc, identifier, note
from .store import digest, stamp, utcnow

MINIMUM = 20
FIELDS = ('route', 'method', 'size', 'requests_per_minute')


def current(inventory, service):
    inventory.require()
    row = inventory._db.execute("""
        SELECT metadata FROM events WHERE tenant=? AND service=? AND kind='baseline_approved'
        ORDER BY id DESC LIMIT 1""", (inventory.tenant, identifier(service))).fetchone()
    if not row:
        return None
    entry = json.loads(row['metadata'])
    if (entry['sample']['tenant'], entry['sample']['service']) != (inventory.tenant, service):
        raise Invalid('Baseline scope mismatch.')
    return entry


def _sample(inventory, service, start, end):
    earliest, latest = _utc(start), _utc(end)
    minutes = int((latest - earliest).total_seconds() // 60)
    if earliest.second or latest.second or not 1 <= minutes <= 1440 or latest > utcnow():
        raise Invalid('Use a completed UTC window of 1 to 1440 whole minutes.')
    profile = inventory.show(service)['revision']
    policy = inventory.show(service, policy=True)['revision']
    rows = inventory._db.execute("""
        SELECT id,at,metadata FROM events WHERE tenant=? AND service=? AND kind='request'
        ORDER BY id DESC LIMIT 1000""", (inventory.tenant, service)).fetchall()
    counts = {field: Counter() for field in FIELDS}
    bins = [0] * minutes
    selected = []
    excluded = Counter()
    clipped = len(rows) == 1000 and rows[-1]['at'] >= start
    # A worker can disappear between replying and submitting its audit event.
    # Consult lifecycle history independently of the bounded request window.
    exits = inventory._db.execute("""
        SELECT metadata FROM events WHERE tenant=? AND service=? AND at>=? AND at<?
          AND kind IN ('worker_exit','worker_recovered')""",
        (inventory.tenant, service, start, end))
    for event in exits:
        data = json.loads(event['metadata'])
        if data.get('lost_events') or data.get('audit_gap_possible'):
            clipped = True
            break
    for row in rows:
        if not start <= row['at'] < end:
            continue
        data = json.loads(row['metadata'])
        if data.get('lost_events'):
            clipped = True
        if (data.get('profile_revision'), data.get('policy_revision')) != (profile, policy):
            excluded['other_revision'] += 1
        elif data.get('inspection') not in ('metadata_only', 'json_contract') or not all(
                data.get(field) for field in ('route', 'method', 'size')):
            excluded['incomplete'] += 1
        elif data['matches'] or not 200 <= data['status'] < 400:
            excluded['match_or_error'] += 1
        else:
            for key in ('route', 'method', 'size'):
                counts[key][data[key]] += 1
            bins[int((_utc(row['at']) - earliest).total_seconds() // 60)] += 1
            selected.append(row['id'])
    counts['requests_per_minute'].update(str(value) for value in bins)
    return dict(tenant=inventory.tenant, service=service, start=start, end=end,
                profile_revision=profile, policy_revision=policy, distributions=counts,
                count=len(selected), excluded=excluded, insufficient=len(selected) < MINIMUM,
                incomplete_history=clipped, selection_sha256=digest(json.dumps(selected).encode()))


def _changes(before, sample):
    if any(s['insufficient'] or s['incomplete_history'] for s in (before, sample)):
        return ['insufficient_evidence']
    changes = []
    for key in FIELDS:
        old, new = before['distributions'][key], sample['distributions'][key]
        a, b = sum(old.values()), sum(new.values())
        if any(abs(old.get(k, 0) * b - new.get(k, 0) * a) * 5 >= a * b for k in old.keys() | new.keys()):
            changes.append(key)
    if (before['profile_revision'], before['policy_revision']) != (
            sample['profile_revision'], sample['policy_revision']):
        changes.append('configuration_revision')
    return changes


def preview(inventory, service, start, end):
    inventory.require(admin=True)
    sample = _sample(inventory, service, start, end)
    previous = current(inventory, service)
    revision = previous['revision'] if previous else 0
    changes = _changes(previous['sample'], sample) if previous else []
    encoded = json.dumps([revision, sample], sort_keys=True).encode()
    return dict(previous_revision=revision, sample=sample, changes=changes, sha256=digest(encoded))


def approve(inventory, service, start, end, expected, approved, reason):
    with inventory._write():
        checked = preview(inventory, service, start, end)
        if checked['previous_revision'] != expected or checked['sha256'] != approved:
            raise Invalid('Review the current baseline and window again before approval.')
        if checked['sample']['insufficient'] or checked['sample']['incomplete_history']:
            raise Invalid('Not enough reliable evidence to replace the baseline.')
        entry = dict(**checked, revision=expected + 1, author=inventory.user, reason=note(reason),
                     approved_at=stamp(utcnow()))
        inventory._event(service, 'baseline_approved', entry)
    return entry
