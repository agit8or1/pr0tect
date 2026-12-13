"""Deterministic metadata-only observations. No candidate can deny a request."""
import hashlib
import json
from pathlib import Path

from .profile import Invalid

RULE_DIGEST = 'ecf6609149a95f35f5b5038590d3559e71746f4b486cebc05e35330bb15dfc1c'
INSPECTION_LIMIT = 64 * 1024


def ruleset():
    data = Path(__file__).with_name('web-rules-v1.json').read_bytes()
    if hashlib.sha256(data).hexdigest() != RULE_DIGEST:
        raise Invalid('Pinned web ruleset digest mismatch.')
    return json.loads(data)


class Monitor:
    def __init__(self, policy):
        self.revision = policy['revision']
        doc = policy['policy']
        if doc['mode'] != 'monitor':
            raise Invalid('Only monitor policies can enter the lab gateway.')
        self.routes = {item['path'].encode(): item for item in doc['routes']}
        self.rules = ruleset()

    def inspect(self, method, target, headers, size):
        # No raw target, header values, cookies, query fields or bodies enter the event.
        route = self.routes.get(target.partition(b'?')[0])
        reasons = []
        matches = []
        if route is None:
            reasons.append('unconfigured_route')
        if size > INSPECTION_LIMIT:
            reasons.append('inspection_budget')
        if any(k == b'content-encoding' and v.lower() != b'identity' for k, v in headers):
            reasons.append('encoded_body')
        if route:
            types = [v.partition(b';')[0].strip().lower() for k, v in headers if k == b'content-type']
            checks = {
                'method': method not in [m.encode() for m in route['methods']],
                'body_size': size > route['max_bytes'],
                'content_type': bool(size and route['content_types'] and
                                     (len(types) != 1 or types[0] not in
                                      [t.encode() for t in route['content_types']])),
            }
            matches = [r['id'] for r in self.rules['rules'] if checks[r['check']]]
        return dict(policy_revision=self.revision, mode='monitor', ruleset=self.rules['version'],
                    route=route['path'] if route else None, matches=matches,
                    inspection='skipped' if reasons else 'metadata_only', gaps=reasons)
