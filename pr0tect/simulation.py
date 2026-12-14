"""Offline review of a single HTTP method allowlist. No traffic replay or deployment."""
import json
import os
import stat
from datetime import timedelta

from .coverage import fingerprint
from .exposure import review
from .monitor import ruleset
from .policy import METHODS
from .offline import INVALID_STATUS
from .profile import Invalid, _shape, _unique, _utc
from .reviews import saved
from .store import stamp, utcnow

FORMAT = 'pr0tect-method-v1'
MAX_BYTES = 8192
# Synthetic workflow contracts for the lab. Each label describes the HTTP method decision only.
FIXTURES = (
    ('Sign in', '/login', 'POST', True),
    ('Upload', '/upload', 'POST', True),
    ('API submission', '/publish', 'POST', True),
    ('Read preview', '/preview', 'GET', True),
    ('Preview headers', '/preview', 'HEAD', True),
    ('Unexpected preview write', '/preview', 'POST', False),
    ('Unexpected API deletion', '/publish', 'DELETE', False),
)
OUTCOMES = ('newly_denied', 'newly_allowed', 'unchanged', 'unevaluable')


def _context(inventory, service, review_id):
    inventory.require(admin=True)
    evidence = saved(inventory, service, review_id)
    fresh = review(inventory, service, evidence['id'])
    binding = fresh['coverage']['binding']
    if (evidence['coverage']['binding'] != binding or not binding['policy_digest'] or
            fresh['version_status'] != 'affected' or evidence['version_status'] != 'affected' or
            any(s['status'] in INVALID_STATUS for s in fresh['sources'] if s['kind'] != 'epss')):
        raise Invalid('A current affected-build review with a configured policy is required.')
    return binding


def _validate(doc, binding, now):
    _shape(doc, {'format', 'binding', 'review_id', 'action', 'route', 'methods', 'expires'})
    if (doc['format'] != FORMAT or doc['action'] != 'monitor' or
            fingerprint(doc['binding']) != fingerprint(binding)):
        raise Invalid('Unsupported format, action or scope.')
    if not isinstance(doc['expires'], str) or not now < _utc(doc['expires']) <= now + timedelta(days=7):
        raise Invalid('The review deadline must be in the next seven days.')
    methods = doc['methods']
    if (not isinstance(methods, list) or not 1 <= len(methods) < len(METHODS)
            or any(m not in METHODS for m in methods) or len(methods) != len(set(methods))):
        raise Invalid('Expected distinct, supported methods with a restricted scope.')


def draft(inventory, service, review_id, route, methods, expires):
    binding = _context(inventory, service, review_id)
    doc = dict(format=FORMAT, binding=binding, review_id=review_id, action='monitor',
               route=route, methods=methods, expires=expires)
    _validate(doc, binding, utcnow())
    _rules(inventory.show(service, binding['policy_revision'], policy=True), route, methods)
    return doc


def _rules(record, route, methods):
    active = {r['path']: r['methods'] for r in record['policy']['routes']}
    if not isinstance(route, str) or route not in active:
        raise Invalid('A candidate must name one existing literal route.')
    if set(active[route]) == set(methods):
        raise Invalid('The selected method list has no change.')
    return active, {**active, route: methods}


def _outcome(before, after):
    if before is None or after is None:
        return 'unevaluable'
    if before == after:
        return 'unchanged'
    return 'newly_allowed' if after else 'newly_denied'


def _counts():
    return dict.fromkeys(OUTCOMES, 0)


def compare(inventory, policy, profile_revision, route, methods):
    """Compare WEB-001 only. No retained request body or header value is needed."""
    inventory.require()
    service = policy['policy']['service']
    if policy['policy']['tenant'] != inventory.tenant:
        raise Invalid('Policy belongs to another tenant.')
    before, after = _rules(policy, route, methods)
    cases = []
    for label, path, verb, allowed in FIXTURES:
        a = verb in before[path] if path in before else None
        b = verb in after[path] if path in after else None
        cases.append(dict(label=label, route=path, method=verb, expected_allow=allowed,
                          current_allow=a, proposed_allow=b, outcome=_outcome(a, b)))
    rows = inventory._db.execute("""SELECT at,metadata FROM events
        WHERE tenant=? AND service=? AND kind='request' ORDER BY id DESC LIMIT 1000""",
        (inventory.tenant, service)).fetchall()
    totals, routes = _counts(), {}
    version = ruleset()['version']
    for row in rows:
        evt = json.loads(row['metadata'])
        path, verb = evt.get('route'), evt.get('method')
        key = path if path in before else 'Unconfigured'
        outcome = 'unevaluable'
        if (path in before and verb in METHODS and evt.get('inspection') in ('metadata_only', 'json_contract')
                and evt.get('gaps') == [] and evt.get('mode') == 'monitor'
                and evt.get('ruleset') == version and evt.get('profile_revision') == profile_revision
                and evt.get('policy_revision') == policy['revision']):
            outcome = _outcome(verb in before[path], verb in after[path])
        totals[outcome] += 1
        routes.setdefault(key, _counts())[outcome] += 1
    return dict(route=route, current=before[route], proposed=methods, ruleset=version,
                policy_revision=policy['revision'], profile_revision=profile_revision, scope='WEB-001',
                samples=len(rows), start=rows[-1]['at'] if rows else None, end=rows[0]['at'] if rows else None,
                retained_limit=len(rows) == 1000, totals=totals, routes=routes, fixtures=cases,
                false_positives=sum(c['expected_allow'] and c['proposed_allow'] is False for c in cases),
                missed=sum(not c['expected_allow'] and c['proposed_allow'] is True for c in cases),
                untested=sum(c['proposed_allow'] is None for c in cases))


def preview(inventory, service, raw):
    inventory.require(admin=True)
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise Invalid('Candidate exceeds the offline review budget.')
    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise Invalid('Expected UTF-8 JSON with unique fields.') from None
    if not isinstance(doc, dict) or not isinstance(doc.get('review_id'), str):
        raise Invalid('Missing review identity.')
    binding = _context(inventory, service, doc['review_id'])
    _validate(doc, binding, utcnow())
    policy = inventory.show(service, policy=True)
    if binding['policy_revision'] != policy['revision'] or fingerprint(policy['policy']) != binding['policy_digest']:
        raise Invalid('Policy changed during review.')
    result = compare(inventory, policy, binding['profile_revision'], doc['route'], doc['methods'])
    return dict(result, mode='offline', deployable=False, as_of=stamp(utcnow()), candidate=doc,
                sha256=fingerprint(doc))


def read_candidate(inventory, service, path):
    inventory.require(admin=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Invalid('Expected a regular candidate file.')
        return preview(inventory, service, stream.read(MAX_BYTES + 1))
