"""Offline, revision-bound preview of monitor settings across one customer's services."""
from copy import deepcopy
import json

from .coverage import fingerprint
from .policy import load_policy
from .profile import MAX_BYTES, Invalid, _shape, _unique, identifier

FIELDS = ('methods', 'max_bytes', 'content_types', 'inspection_bytes')
LEVELS = ('template', 'customer', 'service')
MAX_SERVICES = 64


def _layer(layer, template=None):
    if not isinstance(layer, dict) or len(layer) > 64 or (template is None and not layer):
        raise Invalid('Provide at least one template route and at most 64.')
    for path, values in layer.items():
        if not isinstance(values, dict) or not values or not values.keys() <= set(FIELDS):
            raise Invalid('Use supported route settings only.')
        if template is not None and (path not in template or not values.keys() <= template[path].keys()):
            raise Invalid('An override must refer to a setting in the template.')


def _settings(policy, template, customer, overrides):
    """Validate intermediate policies too, so an override cannot hide an invalid parent."""
    proposed = deepcopy(policy)
    routes = {r['path']: r for r in proposed['routes']}
    if not template.keys() <= routes.keys():
        raise Invalid('A template route is missing from a selected service.')
    original = {r['path']: r for r in policy['routes']}
    layers = (template, customer, overrides)
    for layer in layers:
        if layer:
            for path, values in layer.items():
                routes[path].update(values)
            load_policy(json.dumps(proposed).encode(), policy['tenant'])
    changes = []
    for path in sorted(template):
        for name in FIELDS:
            if name not in template[path]:
                continue
            current = original[path].get(name)
            source = next(i for i in (2, 1, 0) if name in layers[i].get(path, {}))
            value = routes[path][name]
            changed = set(current) != set(value) if name in ('methods', 'content_types') else current != value
            changes.append(dict(route=path, field=name, current=current, template=template[path][name],
                                customer=customer.get(path, {}).get(name), proposed=value,
                                source=LEVELS[source], changed=changed))
    return changes, fingerprint(proposed)


def _review(inv, plan):
    _shape(plan, {'version', 'tenant', 'name', 'template', 'waves'}, {'overrides'})
    if type(plan['version']) is not int or plan['version'] != 1 or plan['tenant'] != inv.tenant:
        raise Invalid('Choose a version 1 plan for the current customer.')
    name = identifier(plan['name'])
    template, customer = plan['template'], plan.get('overrides', {})
    _layer(template)
    _layer(customer, template)
    waves = plan['waves']
    if not isinstance(waves, list) or not 1 <= len(waves) <= 16:
        raise Invalid('Use one to sixteen ordered groups of services.')
    seen, results = set(), []
    for number, targets in enumerate(waves, 1):
        if not isinstance(targets, list) or not targets or len(seen)+len(targets) > MAX_SERVICES:
            raise Invalid('Choose up to 64 services across nonempty groups.')
        for target in targets:
            _shape(target, {'service','profile_revision','policy_revision'}, {'overrides'})
            service = identifier(target['service'])
            if service in seen:
                raise Invalid('Each service may appear only once in a plan.')
            seen.add(service)
            overrides = target.get('overrides', {})
            _layer(overrides, template)
            record, active = inv.show(service), inv.show(service, policy=True)
            if (not record['approved_sha256'] or type(target['profile_revision']) is not int
                    or type(target['policy_revision']) is not int
                    or record['revision'] != target['profile_revision']
                    or active['revision'] != target['policy_revision']):
                raise Invalid('Review current profile and policy revisions for all services.')
            policy = active['policy']
            fields, digest = _settings(policy, template, customer, overrides)
            results.append(dict(service=service, wave=number, profile_revision=record['revision'],
                                policy_revision=active['revision'], current_digest=fingerprint(policy),
                                proposed_digest=digest, settings=fields,
                                changed=sum(f['changed'] for f in fields)))
    return dict(tenant=inv.tenant, name=name, waves=len(waves), services=results,
                changed_services=sum(bool(r['changed']) for r in results), applied=False,
                digest=fingerprint([plan, results]))


def preview(inv, raw):
    if len(raw) > MAX_BYTES:
        raise Invalid('The template plan exceeds 128 KiB.')
    with inv._db:
        inv._db.execute('BEGIN')
        inv.require(admin=True)
        try:
            plan = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        except (RecursionError, ValueError):
            raise Invalid('Use UTF-8 JSON with unique template keys.') from None
        try:
            return _review(inv, plan)
        except RecursionError:
            raise Invalid('Template exceeds the nesting limit.') from None
