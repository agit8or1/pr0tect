"""Evaluate evidence for a declared service and advisory. No policy changes or probes."""
import json
from datetime import timedelta

from .profile import Invalid, _utc
from .store import digest, stamp

FRESH = timedelta(minutes=10)


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def scope_for(profile, policy, advisory, *, signed_inputs=None):
    """A result for one advisory, inventory or policy revision cannot travel to another."""
    doc = profile['profile']
    binding = dict(tenant=doc['tenant'], service=doc['service'], profile_revision=profile['revision'],
                   inventory=profile['approved_sha256'], advisory=advisory,
                   policy_revision=policy['revision'] if policy else None,
                   policy_digest=fingerprint(policy['policy']) if policy else None)
    if signed_inputs:
        binding['signed_inputs'] = signed_inputs
    if policy and any(policy['policy'][k] != binding[k] for k in ('tenant', 'service')):
        raise Invalid('Policy belongs to another service.')
    return dict(binding=binding, listeners=doc['listeners'],
                mode=policy['policy']['mode'] if policy else doc['mode'],
                expires=policy['policy'].get('expires') if policy else None,
                policy_at=policy['saved_at'] if policy else profile['saved_at'],
                profile_at=profile['saved_at'])


def endpoint(path):
    return path['scope'], path['host'], path['port']


def _verdict(scope, path, observation, now):
    if path['via'] == 'direct':
        return 'unavailable', 'This listener bypasses the gateway'
    if path['via'] != 'gateway' or not path.get('check'):
        return 'unverified', 'The listener route has no verified gateway path'
    if not scope['binding']['inventory'] or not scope['binding']['policy_digest']:
        return 'unverified', 'Missing approved inventory or policy'
    if scope['mode'] != 'enforce':
        return 'unverified', 'The configured policy only monitors requests'
    if not scope['expires'] or _utc(scope['expires']) <= now:
        return 'unverified', 'Policy has expired or lacks an expiry'
    if not observation:
        return 'unverified', 'No scoped check'
    checked = _utc(observation['at'])
    if (checked > now or now - checked >= FRESH or
            checked < max(_utc(scope['policy_at']), _utc(scope['profile_at']))):
        return 'unverified', 'The check is stale or outside this revision'
    if observation.get('inspected') is not True:
        return 'unverified', 'Inspection was skipped or incomplete'
    if observation.get('supported') is False:
        return 'unavailable', 'This traffic has no supported mitigation'
    if observation.get('supported') is not True or observation.get('passed') is not True:
        return 'unverified', 'No passing mitigation check'
    return 'complete', 'The scoped enforcement check passed'


def evaluate(scope, now, observations=()):
    """Require independent, fresh evidence for each listener in the inventory."""
    tested = {}
    expected = {endpoint(path) for path in scope['listeners']}
    for result in observations:
        address = endpoint(result)
        if result.get('binding') != scope['binding'] or address not in expected or address in tested:
            raise Invalid('Duplicate or mismatched mitigation check.')
        tested[address] = result
    paths = []
    for path in scope['listeners']:
        observation = tested.get(endpoint(path))
        status, reason = _verdict(scope, path, observation, now)
        paths.append(dict(scope=path['scope'], host=path['host'], port=path['port'], via=path['via'],
                          status=status, reason=reason, checked=observation['at'] if observation else None))
    count = sum(p['status'] == 'complete' for p in paths)
    if count and count == len(paths):
        state, reason = 'complete', 'All declared listeners passed within the tested scope'
    elif count:
        state, reason = 'partial', 'At least one listener lacks verified coverage'
    elif paths and all(p['status'] == 'unavailable' for p in paths):
        state, reason = 'unavailable', 'No declared listener has a supported gateway mitigation'
    elif not paths:
        state, reason = 'unverified', 'No listeners declared'
    else:
        state, reason = 'unverified', 'No verified enforcement across the declared listeners'
    return dict(status=state, at=stamp(now), reason=reason, binding=scope['binding'], paths=paths,
                passed=count, total=len(paths), mode=scope['mode'], expires=scope['expires'])
