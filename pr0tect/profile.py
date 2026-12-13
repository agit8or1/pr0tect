"""Validation and review of operator-supplied service snapshots. No network I/O."""
import ipaddress
import json
import re
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlsplit

MAX_BYTES = 128 * 1024
FRESHNESS = timedelta(days=7)
FIELDS = ('owner', 'hostname', 'upstream', 'product', 'version_source', 'reviewed_on')
LISTENER = {'scope', 'host', 'port', 'via'}
OBSERVATION = {'instance', 'product', 'component', 'build', 'source', 'observed_at'}


class Invalid(ValueError):
    """Safe to display without echoing untrusted input."""


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,62}', value):
        raise Invalid('Expected a lower-case identifier of 1 to 63 letters, digits, - or _.')
    return value


def note(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 256
            or not value.isprintable() or value != value.strip() or '-----BEGIN' in value):
        raise Invalid('Expected 1 to 256 printable characters without padding or key material.')
    return value


def _host(value):
    note(value)
    try:
        if '%' not in value:
            return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    labels = value.split('.')
    if (len(value) > 253 or labels[-1].isdigit() or
            any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', x)
                for x in labels)):
        raise Invalid('Invalid DNS name or IP address.')
    return value.lower()


def _origin(value):
    # Accept only an origin. Reject credentials, path/query data and ambiguous ports.
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        raise Invalid('Invalid upstream origin.') from None
    if (url.scheme not in ('http', 'https') or not url.hostname or url.path not in ('', '/')
            or not value.isascii() or any(c in value for c in '@?#%\\')
            or url.netloc.endswith(':') or port == 0):
        raise Invalid('Use an HTTP(S) origin without credentials, path, query or fragment.')
    host = _host(url.hostname)
    authority = f'[{host}]' if ':' in host else host
    if port is not None:
        authority += f':{port}'
    if url.netloc.lower() != authority:
        raise Invalid('Use a canonical host and port for the upstream.')
    return f'{url.scheme}://{authority}'


def _utc(value):
    try:
        if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', value, re.ASCII):
            raise ValueError
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        raise Invalid('Use a valid UTC observation time in YYYY-MM-DDTHH:MM:SSZ format.') from None


def _unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise Invalid('Duplicate JSON field.')
    return record


def _shape(record, required, optional=()):
    if not isinstance(record, dict) or not required <= record.keys() <= required.union(optional):
        raise Invalid('Unexpected or missing fields in profile, listener or observation.')


def load_profile(data, tenant, now):
    if len(data) > MAX_BYTES:
        raise Invalid('Profile exceeds 128 KiB.')
    try:
        record = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise Invalid('Expected valid UTF-8 JSON with unique field names.') from None

    _shape(record, {'tenant', 'service'}, (*FIELDS, 'listeners', 'observations', 'mode'))
    if identifier(record['tenant']) != identifier(tenant):
        raise Invalid('Profile belongs to a different tenant.')
    identifier(record['service'])
    if record.setdefault('mode', 'monitor') != 'monitor':
        raise Invalid('Only monitor mode is available.')
    for field in FIELDS:
        if field in record:
            note(record[field])
    if 'hostname' in record:
        record['hostname'] = _host(record['hostname'])
    if 'upstream' in record:
        record['upstream'] = _origin(record['upstream'])
    if 'version_source' in record:
        identifier(record['version_source'])
    if 'reviewed_on' in record:
        try:
            day = date.fromisoformat(record['reviewed_on'])
            if day.isoformat() != record['reviewed_on'] or day > now.date():
                raise ValueError
        except ValueError:
            raise Invalid('Review date must be YYYY-MM-DD and cannot be in the future.') from None

    for field in ('listeners', 'observations'):
        entries = record.setdefault(field, [])
        if not isinstance(entries, list) or len(entries) > 128:
            raise Invalid(f'Expected a list of at most 128 {field}.')

    endpoints = set()
    for entry in record['listeners']:
        _shape(entry, LISTENER, {'check'})
        entry['host'] = _host(entry['host'])
        if (entry['scope'] not in ('public', 'private')
                or entry['via'] not in ('gateway', 'direct', 'unknown')
                or type(entry['port']) is not int or not 1 <= entry['port'] <= 65535):
            raise Invalid('Invalid listener scope, route or port.')
        if 'check' in entry:
            note(entry['check'])
        endpoint = (entry['scope'], entry['host'], entry['port'])
        if endpoint in endpoints:
            raise Invalid('Duplicate listener.')
        endpoints.add(endpoint)

    sources = set()
    for obs in record['observations']:
        _shape(obs, OBSERVATION, ('ecosystem', 'package'))
        if ('ecosystem' in obs) != ('package' in obs):
            raise Invalid('Supply both the package name and ecosystem for advisory matching.')
        for value in obs.values():
            note(value)
        key = tuple(identifier(obs[k]) for k in ('instance', 'component', 'source'))
        if key in sources:
            raise Invalid('Provide one observation per instance, component and source.')
        sources.add(key)
        if _utc(obs['observed_at']) > now:
            raise Invalid('Observation time cannot be in the future.')
    return record


def review(profile, now):
    """Recompute gaps at read time. A complete profile never implies verified protection."""
    missing = [key for key in (*FIELDS, 'listeners', 'observations') if not profile.get(key)]
    issues = []
    if missing:
        issues.append('Missing ' + ', '.join(key.replace('_', ' ') for key in missing))
    listeners = profile['listeners']
    if listeners and 'hostname' in profile and not any(
            entry['host'] == profile['hostname'] for entry in listeners):
        issues.append('The declared hostname is missing from the listener list')
    if any(x['via'] == 'direct' for x in listeners):
        bypass = 'direct'
        issues.append('A direct route bypasses the gateway')
    elif not listeners or any(x['via'] == 'unknown' or not x.get('check') for x in listeners):
        bypass = 'unknown'
    else:
        bypass = 'none reported'
    if any(x['via'] == 'unknown' or not x.get('check') for x in listeners):
        issues.append('Check the route and record the evidence for each listener')

    groups = defaultdict(list)
    for obs in profile['observations']:
        groups[obs['instance'], obs['component']].append(obs)
    for (instance, component), observations in sorted(groups.items()):
        label = f'{instance} / {component}'
        ages = [now - _utc(o['observed_at']) for o in observations]
        if max(ages) > FRESHNESS:
            issues.append(f'{label} has evidence older than {FRESHNESS.days} days')
        if min(ages) < timedelta(0):
            issues.append(f'{label} has future-dated evidence')
        identities = {(o['product'].casefold(), o['build']) for o in observations}
        if len(identities) > 1 or ('product' in profile and any(
                product != profile['product'].casefold() for product, _ in identities)):
            issues.append(f'{label} has conflicting product or build evidence')
        if 'version_source' in profile and not any(
                o['source'] == profile['version_source'] for o in observations):
            issues.append(f'{label} lacks evidence from the declared version source')
    return {'missing': missing, 'bypass': bypass, 'issues': issues}
