"""Offline applicability preview. No execution or policy-writing capability."""
import json


def _name(value):
    return value.strip().casefold() if isinstance(value, str) else ''


def _inventory(snapshots, now):
    """Return the shared product set, or None when absence cannot be established."""
    if type(now) not in (int, float) or not 0 <= now < float('inf'):
        return None
    products = set()
    seen = False
    for snap in snapshots or ():
        if not isinstance(snap, dict):
            return None
        observed = snap.get('observed')
        if (snap.get('complete') is not True or snap.get('conflict') is not False
                or type(observed) not in (int, float) or not 0 <= observed <= now
                or now - observed >= 900 or not isinstance(snap.get('products'), list)):
            return None
        for item in snap['products']:
            name = _name(item)
            if not name:
                return None
            products.add(name)
        seen = True
    return products if seen else None


def _classify(rule, products):
    if rule.get('universal', False) is not False or rule.get('direction') != 'inbound':
        return 'keep: shared or outbound'
    product = _name(rule.get('product'))
    if not product or rule.get('exclusive') is not True:
        return 'keep: uncertain mapping'
    if products is None:
        return 'keep: incomplete or stale'
    if product in products:
        return 'keep: applicable'
    return 'dormant: verified absent'


def classify(rule, snapshots, now):
    return _classify(rule, _inventory(snapshots, now))


def preview(rules, snapshots, now):
    index = {}
    for rule in rules:
        key = rule.get('id') if isinstance(rule, dict) else None
        if not _name(key) or key in index:
            raise ValueError('invalid or duplicate ID')
        index[key] = rule
    for rule in index.values():
        deps = rule.get('requires', [])
        if not isinstance(deps, list) or any(not _name(dep) or dep not in index for dep in deps):
            raise ValueError('invalid or missing dependency')
    products = _inventory(snapshots, now)
    results = {key: _classify(r, products) for key, r in index.items()}
    pending = [k for k, v in results.items() if v.startswith('keep')]
    while pending:
        key = pending.pop()
        for dep in index[key].get('requires', []):
            if results[dep].startswith('dormant'):
                results[dep] = 'keep: dependency'
                pending.append(dep)
    return results


def demo():
    rule = dict(id='vendor-in', direction='inbound', product='linksys', exclusive=True)
    rules = [rule, dict(rule, id='vendor-out', direction='outbound'),
             dict(id='generic', universal=True)]
    base = dict(complete=True, conflict=False, products=['other'], observed=100)
    present = dict(base, products=['linksys'])
    for name, scopes, now in [('Absent', [base], 120), ('New device', [present], 130),
                              ('Stale', [base], 1100), ('Shared', [base, present], 140),
                              ('Removal confirmed', [dict(base, observed=1200)], 1210)]:
        print(name, json.dumps(preview(rules, scopes, now)))


if __name__ == '__main__':
    demo()
