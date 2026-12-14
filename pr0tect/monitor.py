"""Metadata and optional JSON contract observations. Rules never deny requests directly."""
import hashlib
import json
import zlib
from pathlib import Path

from .custom import CustomRules
from .policy import MONITOR_METHODS
from .profile import Invalid
from .sources import Budget, Sources

RULE_DIGEST = '9a9ddd5075fe5d7298a8e8e2d3fd9003bc10db499caaf1d9f7c308e8f51e3ccd'
INSPECTION_LIMIT = 64 * 1024


def ruleset():
    data = Path(__file__).with_name('web-rules-v2.json').read_bytes()
    if hashlib.sha256(data).hexdigest() != RULE_DIGEST:
        raise Invalid('Pinned web ruleset digest mismatch.')
    return json.loads(data)


def body_budget(headers, size, body, plain_limit=INSPECTION_LIMIT):
    """Return a known size lower bound and any gap. Never change the forwarded body."""
    encodings = [v.strip().lower() for k, v in headers if k == b'content-encoding']
    if not encodings or encodings == [b'identity']:
        return size, 'inspection_budget' if size > plain_limit else None
    if size > INSPECTION_LIMIT:
        return size, 'inspection_budget'
    if encodings != [b'gzip'] or body is None or len(body) != size:
        return size, 'encoded_body'
    # A single bounded call checks the gzip trailer too. Never flush past the cap
    # or start a second stream. Every undecoded suffix is an inspection gap.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        total = len(decoder.decompress(body, INSPECTION_LIMIT + 1))
    except zlib.error:
        return size, 'encoded_body'
    if total > INSPECTION_LIMIT:
        return total, 'expansion_limit'
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        return size, 'encoded_body'
    return max(size, total), None


class Monitor:
    def __init__(self, policy):
        self.revision = policy['revision']
        doc = policy['policy']
        if doc['mode'] != 'monitor':
            raise Invalid('Only monitor policies can enter the lab gateway.')
        self.routes = {item['path'].encode(): item for item in doc['routes']}
        self.rules = ruleset()
        self.custom = CustomRules(doc['custom_rules']) if doc.get('custom_rules') else None
        self.sources = Sources(doc['sources']) if 'sources' in doc else None
        self.service_rate = Budget(doc['rate']) if 'rate' in doc else None
        self.route_rates = {path: Budget(r['rate']) for path, r in self.routes.items() if 'rate' in r}

    def rate_checks(self, path):
        checks = {}
        if self.service_rate:
            checks['service_rate'] = self.service_rate.exceeded()
        if path in self.route_rates:
            checks['route_rate'] = self.route_rates[path].exceeded()
        return checks

    def inspect(self, method, target, headers, size, peer, *, body=None, rates=None):
        # No raw target, header values, cookies, query fields or bodies enter the event.
        path = target.partition(b'?')[0]
        route = self.routes.get(path)
        reasons, checks, source_fields = [], {}, {}
        if self.sources:
            checks, reasons, source = self.sources.evaluate(peer, headers)
            source_fields = dict(source=source, source_snapshot=self.sources.snapshot)
            if self.sources.feed:
                source_fields['reputation_sha256'] = self.sources.feed['sha256']
        checks.update(self.rate_checks(path) if rates is None else rates)
        if route is None:
            reasons.append('unconfigured_route')
        limit = route.get('inspection_bytes', INSPECTION_LIMIT) if route else INSPECTION_LIMIT
        measured, gap = body_budget(headers, size, body, limit)
        if gap:
            reasons.append(gap)
        if route:
            types = [v.partition(b';')[0].strip().lower() for k, v in headers if k == b'content-type']
            checks.update({
                'method': method not in [m.encode() for m in route['methods']],
                'body_size': measured > route['max_bytes'],
                'content_type': bool(size and route['content_types'] and
                                     (len(types) != 1 or types[0] not in
                                      [t.encode() for t in route['content_types']])),
            })
        matches = [r['id'] for r in self.rules['rules'] if checks.get(r['check'])]
        inspection = 'metadata_only'
        if self.custom:
            hits, missing, checked = self.custom.inspect(method, path, headers, size, measured, body, gap)
            matches.extend(hits)
            if missing and missing not in reasons:
                reasons.append(missing)
            if checked:
                inspection = 'json_contract'
        verb = next((name for name in MONITOR_METHODS if method == name.encode()), 'other')
        bucket = 'empty' if not size else 'small' if size <= 8192 else 'medium' if size <= 65536 else 'large'
        return dict(method=verb, size=bucket, policy_revision=self.revision, mode='monitor', ruleset=self.rules['version'],
                    route=route['path'] if route else None, matches=matches,
                    inspection='skipped' if reasons else inspection, gaps=reasons, **source_fields)
