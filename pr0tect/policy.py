"""Strict, versioned monitor policies for the HTTP lab."""
import json
import re

from .custom import validate as validate_custom
from .sources import Budget, Sources
from .profile import MAX_BYTES, Invalid, _shape, _unique, identifier

METHODS = ('GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH')
# Additional verbs are recognized in monitor policies only. Keep candidate rule scope unchanged.
MONITOR_METHODS = METHODS + ('PROPFIND','PROPPATCH','MKCOL','COPY','MOVE','LOCK','UNLOCK','REPORT')


def literal_path(path):
    if not isinstance(path,str) or len(path)>128 or not path.startswith('/') or '//' in path:
        return False
    # Allow only these literal Exchange endpoints, never arbitrary file extensions.
    if path in ('/Autodiscover/Autodiscover.xml', '/autodiscover/autodiscover.xml',
                '/owa/auth/logon.aspx', '/owa/auth.owa'):
        return True
    return all(re.fullmatch(r'[A-Za-z0-9_-]+(?:[.]php)?',part)
               for part in path.strip('/').split('/') if part)


def load_policy(data, tenant):
    if len(data) > MAX_BYTES:
        raise Invalid('Policy exceeds 128 KiB.')
    try:
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise Invalid('Invalid policy JSON or duplicate key.') from None
    _shape(doc, {'tenant', 'service', 'mode', 'routes', 'version'}, {'sources', 'rate', 'custom_rules'})
    if 'sources' in doc:
        Sources(doc['sources'])
    if 'rate' in doc:
        Budget(doc['rate'])
    identifier(doc['service'])
    if identifier(doc['tenant']) != tenant:
        raise Invalid('Policy scope mismatch.')
    if type(doc['version']) is not int or doc['version'] != 1 or doc['mode'] != 'monitor':
        raise Invalid('Only version 1 monitor policies are supported. Promotion is disabled.')
    if not isinstance(doc['routes'], list) or not 1 <= len(doc['routes']) <= 64:
        raise Invalid('A policy needs 1 to 64 routes.')
    paths = set()
    for route in doc['routes']:
        _shape(route, {'path', 'methods', 'max_bytes', 'content_types'}, {'rate', 'inspection_bytes'})
        if 'rate' in route:
            Budget(route['rate'])
        path = route['path']
        if not literal_path(path) or path in paths:
            raise Invalid('Use unique literal route paths.')
        paths.add(path)
        methods, types = route['methods'], route['content_types']
        if (not isinstance(methods, list) or not methods or any(m not in MONITOR_METHODS for m in methods)
                or len(set(methods)) != len(methods)):
            raise Invalid('Invalid HTTP methods.')
        if (not isinstance(types, list) or len(types) > 16 or any(
                not isinstance(t, str) or not re.fullmatch(r'[a-z0-9.+-]{1,48}/[a-z0-9.+-]{1,64}', t)
                for t in types)):
            raise Invalid('Invalid content types.')
        if type(route['max_bytes']) is not int or not 0 <= route['max_bytes'] <= 1048576:
            raise Invalid('Invalid body size budget.')
        if 'inspection_bytes' in route:
            budget = route['inspection_bytes']
            if type(budget) is not int or not 65536 <= budget <= min(route['max_bytes'], 262144):
                raise Invalid('Use 64 to 256 KiB within the approved route size limit.')
    validate_custom(doc.get('custom_rules', []), paths, METHODS)
    return doc
