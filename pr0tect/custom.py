"""Bounded, opt-in request rules for one service. No code, paths or remote schema lookups."""
import hashlib
import json
import math
import re

from .profile import Invalid, _shape, _unique

MAX_RULES = 64
MAX_JSON = 65536
TYPES = {'string': (str,), 'integer': (int,), 'number': (int, float), 'boolean': (bool,),
         'object': (dict,), 'array': (list,), 'null': (type(None),)}
FIELDS = {'request': set(), 'media_type': {'value'}, 'body_over': {'bytes'}, 'json': {'schema'}}


def rule_id(rule):
    # Bind a pause to a definition. Editing it cannot transfer a pause to a different rule.
    if rule['kind'] == 'json':
        rule = dict(rule, schema=dict(rule['schema'], required=sorted(rule['schema']['required'])))
    raw = json.dumps(rule, sort_keys=True, separators=(',', ':')).encode()
    return 'USR-' + hashlib.sha256(b'pr0tect-custom-v1\0'+raw).hexdigest()[:24]


def _contract(schema):
    _shape(schema, {'type', 'properties', 'required', 'additionalProperties'})
    props, required = schema['properties'], schema['required']
    if (schema['type'] != 'object' or type(schema['additionalProperties']) is not bool
            or not isinstance(props, dict) or not 1 <= len(props) <= 16
            or not isinstance(required, list) or len(required) > len(props)
            or any(not isinstance(key, str) or key not in props for key in required)
            or len(required) != len(set(required))):
        raise Invalid('Use a flat object schema with distinct required fields.')
    for name, spec in props.items():
        _shape(spec, {'type'})
        if (not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,47}', name)
                or not isinstance(spec['type'], str) or spec['type'] not in TYPES):
            raise Invalid('Unsupported JSON field or type.')


def validate(rules, routes, methods):
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise Invalid('A service supports up to 64 custom monitor rules.')
    ids, contracts = set(), set()
    for rule in rules:
        kind = rule.get('kind') if isinstance(rule, dict) else None
        if not isinstance(kind, str) or kind not in FIELDS:
            raise Invalid('Choose a supported rule type.')
        _shape(rule, {'kind', 'route', 'method'} | FIELDS[kind])
        if (not isinstance(rule['route'], str) or rule['route'] not in routes
                or rule['method'] not in methods):
            raise Invalid('Choose a configured route and supported method.')
        if kind == 'media_type' and (not isinstance(rule['value'], str) or not re.fullmatch(
                r'[a-z0-9.+-]{1,48}/[a-z0-9.+-]{1,64}', rule['value'])):
            raise Invalid('Use a lowercase media type.')
        if kind == 'body_over' and (type(rule['bytes']) is not int or not 0 <= rule['bytes'] < 1048576):
            raise Invalid('Choose a size from 0 through 1048575 bytes.')
        if kind == 'json':
            _contract(rule['schema'])
            key = rule['method'], rule['route']
            if key in contracts:
                raise Invalid('Only one JSON contract per method and route is allowed.')
            contracts.add(key)
        signature = rule_id(rule)
        if signature in ids:
            raise Invalid('That custom rule already exists.')
        ids.add(signature)


def _number(raw):
    n = float(raw)
    if not math.isfinite(n):
        raise ValueError
    return n


def _integer(raw):
    if len(raw) > 128:
        raise ValueError
    return int(raw)


def _valid(schema, body):
    try:
        obj = json.loads(body.decode('utf-8'), object_pairs_hook=_unique,
                         parse_float=_number, parse_int=_integer, parse_constant=_number)
    except (ValueError, RecursionError, OverflowError):
        return False
    if type(obj) is not dict or any(name not in obj for name in schema['required']):
        return False
    properties = schema['properties']
    for name, value in obj.items():
        if name not in properties:
            if not schema['additionalProperties']:
                return False
        elif type(value) not in TYPES[properties[name]['type']]:
            return False
    return True


class CustomRules:
    """Index by endpoint once per worker. Discard parsed bodies immediately."""
    def __init__(self, rules):
        self.endpoints, self.labels = {}, {}
        for rule in rules:
            key = rule['method'].encode(), rule['route'].encode()
            signature = rule_id(rule)
            self.endpoints.setdefault(key, []).append((signature, rule))
            description = {'request': 'any request', 'json': 'JSON contract',
                           'media_type': rule.get('value'), 'body_over': f"over {rule.get('bytes')} bytes"}
            self.labels[signature] = ' '.join((rule['method'], rule['route'], '·',
                                               description[rule['kind']], '·', signature))

    def inspect(self, verb, path, headers, size, measured, body, gap):
        rules = self.endpoints.get((verb, path))
        if not rules:
            return [], None, False
        media = [v.partition(b';')[0].strip().lower() for k,v in headers if k == b'content-type']
        matches, missing, inspected = [], None, False
        for key, rule in rules:
            kind = rule['kind']
            if kind == 'request':
                hit = True
            elif kind == 'media_type':
                hit = media == [rule['value'].encode()]
            elif kind == 'body_over':
                hit = measured > rule['bytes']
            else:
                encoding = [v.strip().lower() for k,v in headers if k == b'content-encoding']
                if gap or size > MAX_JSON or encoding not in ([], [b'identity']) or (
                        size and (body is None or len(body) != size)):
                    missing = gap or 'json_unavailable'
                    continue
                inspected = True
                hit = media != [b'application/json'] or not _valid(rule['schema'], body or b'')
            if hit:
                matches.append(key)
        return matches, missing, inspected
