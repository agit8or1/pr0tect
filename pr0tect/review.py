"""Restricted monitor-policy choices for the disposable Atlas dashboard."""
from copy import deepcopy
import hashlib
import json

from .monitor import Monitor
from .policy import load_policy
from .profile import Invalid

DEFAULT = 7
MAX_REVISIONS = 64
# Method, path, body, headers, expected status and rule IDs. No user-defined destinations.
JSON = {'Content-Type': 'application/json'}
CASES = {
    'preview': ('GET', '/preview', None, {}, 200, []),
    'publish': ('POST', '/publish', b'{"state":"ready"}', JSON, 200, []),
    'method': ('POST', '/preview', None, {}, 200, ['WEB-001']),
    'media': ('POST', '/publish', b'example', {'Content-Type': 'text/plain'}, 200, ['WEB-003']),
    'medium': ('POST', '/publish', b'"' + b'x' * 16382 + b'"', JSON, 200, ['WEB-002']),
    'large': ('POST', '/publish', b'"' + b'x' * 65536 + b'"', JSON, 200, ['WEB-002']),
    'missing': ('POST', '/publish', b'{}', JSON, 200, []),
    'wrongtype': ('POST', '/publish', b'{"state":false}', JSON, 200, []),
    'host': ('GET', '/preview', None, {'Host': 'unknown.example'}, 421, []),
}
MIX = ['preview', 'publish', 'method', 'preview', 'media', 'large', 'publish', 'host']


def candidate(base, mask):
    """Each bit retains one original check. Only fixed route variations are permitted."""
    if type(mask) is not int or not 0 <= mask <= 7:
        raise Invalid('Unknown lab policy choice.')
    doc = deepcopy(base)
    routes = {route['path']: route for route in doc['routes']}
    if not mask & 1:
        routes['/preview']['methods'].append('POST')
    if not mask & 2:
        routes['/publish']['max_bytes'] = 131072
    if not mask & 4:
        routes['/publish']['content_types'].append('text/plain')
    return load_policy(json.dumps(doc).encode(), 'atlas')


def options_for(base):
    """Compute previews with independent monitors, without exercising any network."""
    options = []
    for mask in range(8):
        policy = candidate(base, mask)
        engine = Monitor(dict(revision=0, policy=policy))
        decisions = {}
        for name, (method, path, body, headers, status, _) in CASES.items():
            if status != 200:
                continue
            fields = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
            decision = engine.inspect(method.encode(), path.encode(), fields,
                                      len(body or b''), '127.0.0.1', body=body)
            decisions[name] = dict(route=path, matches=decision['matches'], gaps=decision['gaps'])
        raw = json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()
        options.append(dict(mask=mask, digest=hashlib.sha256(raw).hexdigest(), cases=decisions,
                            routes=policy['routes']))
    return options
