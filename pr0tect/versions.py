"""Conservative, offline version decisions for approved package observations."""
import re
from collections import defaultdict
from functools import lru_cache

from .profile import FRESHNESS, Invalid, _utc


@lru_cache(maxsize=4096)
def semver(value):
    """Comparable SemVer 2.0 precedence key. Build metadata is not a tiebreaker."""
    if not isinstance(value, str) or len(value) > 256:
        return None
    core, plus, metadata = value.partition('+')
    numbers, dash, suffix = core.partition('-')
    parts = numbers.split('.')
    if len(parts) != 3 or any(not re.fullmatch(r'0|[1-9][0-9]*', p) for p in parts):
        return None
    pre = []
    for present, identifiers in ((dash, suffix), (plus, metadata)):
        if not present:
            continue
        for token in identifiers.split('.'):
            if not re.fullmatch('[0-9A-Za-z-]+', token):
                return None
            if present == '-':
                if token.isdigit() and len(token) > 1 and token.startswith('0'):
                    return None
                pre.append((0, int(token)) if token.isdigit() else (1, token))
    return (*map(int, parts), not dash, tuple(pre))


def check_range(events):
    """Only accept increasing, paired transitions with an optional open end."""
    active, previous = False, None
    for n, event in enumerate(events):
        kind, raw = next(iter(event.items()))
        point = (-1,) if n == 0 and (kind, raw) == ('introduced', '0') else semver(raw)
        if (point is None or (previous is not None and point <= previous)
                or (kind == 'introduced') == active
                or (kind in ('limit', 'last_affected') and n != len(events) - 1)):
            raise Invalid('Ambiguous or malformed semantic version range.')
        active, previous = not active, point


def range_result(build, interval):
    version = semver(build)
    if version is None or interval['type'] != 'SEMVER':
        return 'unknown', 'Unsupported range type or build syntax'
    current = 'unaffected', 'Build precedes the first affected interval'
    for event in interval['events']:
        kind, raw = next(iter(event.items()))
        bound = (-1,) if raw == '0' else semver(raw)
        if version < bound:
            break
        if kind == 'introduced':
            current = 'affected', f'Affected interval starts at {raw}'
        elif kind == 'fixed':
            current = 'unaffected', f'Vendor fixed boundary at {raw}'
        elif kind == 'limit':
            return 'unknown', f'Coverage ends before {raw}'
        elif kind == 'last_affected' and version > bound:
            return 'unknown', f'Last known affected version is {raw}'
    return current


def package_result(build, packages):
    explicit = any(build in p['versions'] for p in packages)
    references = {b['reference'] for p in packages for b in p.get('backports', []) if b['build'] == build}
    if references:
        if explicit:
            return 'unknown', 'Exact affected build conflicts with backport evidence'
        return 'unaffected', 'Vendor backport for this exact build · ' + ', '.join(sorted(references))
    if explicit:
        return 'affected', 'Exact build listed by vendor'
    results = [range_result(build, r) for p in packages for r in p.get('ranges', [])]
    for state in ('affected', 'unknown'):
        for decision in results:
            if decision[0] == state:
                return decision
    if not results or any(not p.get('ranges') for p in packages):
        return 'unknown', 'No exact match and no complete range evidence'
    return 'unaffected', ' · '.join(dict.fromkeys(reason for _, reason in results))


def assess(record, when, advisory):
    """Keep unknown replicas visible even if a second instance is affected."""
    if not record or not record['approved_sha256'] or _utc(record['saved_at']) > when:
        return 'unknown', 'Missing approved inventory for this time', []
    if advisory['conflict']:
        return 'unknown', 'Sources disagree on versions or withdrawal', []
    claims = [c for c in advisory['claims'] if c['kind'] == 'osv' and not c['withdrawn']]
    if not claims:
        return 'unknown', 'No active vendor record', []
    profile = record['profile']
    grouped = defaultdict(list)
    for obs in profile['observations']:
        grouped[obs['instance'], obs['component']].append(obs)
    decisions = []
    for observations in grouped.values():
        obs = next((o for o in observations if o['source'] == profile.get('version_source')), None)
        item = dict(obs or observations[0], status='unknown')
        decisions.append(item)
        if not obs or 'package' not in obs:
            item['reason'] = 'Missing package or declared version source'
            continue
        if len({(x['product'], x['build'], x.get('package'), x.get('ecosystem')) for x in observations}) != 1:
            item['reason'] = 'Inventory sources disagree'
            continue
        observed = _utc(obs['observed_at'])
        if not observed <= when or when - observed > FRESHNESS:
            item['reason'] = 'Version evidence missing at the relevant time'
            continue
        results = []
        for claim in claims:
            packages = [p for p in claim['packages'] if
                        (p['ecosystem'], p['name']) == (obs['ecosystem'], obs['package'])]
            if packages:
                status, reason = package_result(obs['build'], packages)
                results.append(dict(advisory=claim['id'], feed=claim['source'], revision=claim['revision'],
                                    status=status, reason=reason))
        if not results:
            item['reason'] = 'No matching package and ecosystem'
            continue
        item.update(results[0], claims=results)
        if len({x['status'] for x in results}) != 1:
            item.update(status='unknown', reason='Conflicting version conclusions')
    for state in ('affected', 'unknown', 'unaffected'):
        for item in decisions:
            if item['status'] == state:
                return state, item['reason'], decisions
    return 'unknown', 'No component observations', decisions
