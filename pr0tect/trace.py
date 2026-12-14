"""Evaluate one synthetic request with a fresh monitor, without forwarding or recording it."""
import json
import re

from .custom import rule_id
from .monitor import Monitor
from .policy import METHODS
from .profile import Invalid, MAX_BYTES, _shape, _unique


def evaluate(policy, method, route, media, body):
    if method not in METHODS or route not in [r['path'] for r in policy['policy']['routes']]:
        raise Invalid('Choose a supported method and configured route.')
    if media is not None and (not isinstance(media, str) or not re.fullmatch(
            r'[a-z0-9.+-]{1,48}/[a-z0-9.+-]{1,64}', media)):
        raise Invalid('Use a lowercase content type or omit it.')
    headers = [] if media is None else [(b'content-type', media.encode())]
    engine = Monitor(policy)
    event = engine.inspect(method.encode(), route.encode(), headers, len(body), None, body=body, rates={})
    if engine.service_rate or route.encode() in engine.route_rates:
        event['gaps'].append('live_rate_not_simulated')
    if engine.sources:
        event['gaps'].append('source_not_simulated')
    result = []
    index = engine.custom.endpoints if engine.custom else {}
    for key, rule in index.get((method.encode(), route.encode()), ()):
        matched = key in event['matches']
        unknown = (rule['kind'] == 'json' and not matched
                   and any(g in event['gaps'] for g in ('inspection_budget', 'json_unavailable')))
        result.append(dict(id=key, result='unknown' if unknown else 'match' if matched else 'clear'))
    return dict(revision=policy['revision'], method=method, route=route, matches=event['matches'],
                gaps=event['gaps'], custom=result, forwarded=False)


def offline(inventory, service, revision, raw):
    inventory.require(admin=True)
    if len(raw) > MAX_BYTES:
        raise Invalid('Use a synthetic request under 128 KiB.')
    try:
        sample = json.loads(raw.decode(), object_pairs_hook=_unique)
        _shape(sample, {'method', 'route'}, {'content_type', 'body'})
        body = sample.get('body', '').encode('utf-8')
    except (ValueError, AttributeError, RecursionError):
        raise Invalid('Use a valid request sample with a UTF-8 text body.') from None
    return evaluate(inventory.show(service, revision, policy=True), sample['method'], sample['route'],
                    sample.get('content_type'), body)


def examples(policy, rule):
    """Build benign fixtures from a reviewed definition, never from retained client data."""
    kind = rule['kind']
    if kind == 'json':
        values = {'string':'sample', 'integer':1, 'number':1.5, 'boolean':True,
                  'array':[], 'object':{}, 'null':None}
        sample = {name:values[prop['type']] for name,prop in rule['schema']['properties'].items()}
        cases = [('Valid object', 'application/json', json.dumps(sample).encode()),
                 ('Wrong root type', 'application/json', b'[]')]
        if rule['schema']['required']:
            del sample[rule['schema']['required'][0]]
            cases.append(('Missing required field', 'application/json', json.dumps(sample).encode()))
    elif kind == 'body_over':
        cases = [('At limit', 'text/plain', b'a'*rule['bytes']),
                 ('One byte over', 'text/plain', b'a'*(rule['bytes']+1))]
    elif kind == 'media_type':
        cases = [('Selected type', rule['value'], b'{}'), ('No content type', None, b'{}')]
    else:
        cases = [('Selected request', None, b'')]
    key = rule_id(rule)
    results = []
    for name, media, body in cases:
        trace = evaluate(policy, rule['method'], rule['route'], media, body)
        status = next(item['result'] for item in trace['custom'] if item['id'] == key)
        results.append(dict(name=name, result=status, gaps=trace['gaps']))
    return results
