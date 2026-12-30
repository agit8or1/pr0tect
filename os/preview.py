"""Offline applicability preview. No execution or policy-writing capability."""
import json


def classify(rule, snapshots, now):
    """One shared sensor. Exclude only verified single-product inbound rules."""
    if rule.get('universal') or rule.get('direction') != 'inbound':
        return 'keep: shared or outbound'
    product = rule.get('product')
    if not product or rule.get('exclusive') is not True or not snapshots:
        return 'keep: uncertain mapping'
    for snap in snapshots:
        if (snap.get('complete') is not True or snap.get('conflict', True)
                or not 0 <= now - snap['observed'] < 900
                or not isinstance(snap.get('products'), list)):
            return 'keep: incomplete or stale'
        if product in snap['products']:
            return 'keep: applicable'
    return 'dormant: verified absent'


def preview(rules, snapshots, now):
    index = {r['id']: r for r in rules}
    if len(index) != len(rules):
        raise ValueError('duplicate IDs')
    results = {key: classify(r, snapshots, now) for key, r in index.items()}
    pending = [k for k, v in results.items() if v.startswith('keep')]
    while pending:
        key = pending.pop()
        for dep in index[key].get('requires', []):
            if dep not in index:
                raise ValueError('missing dependency')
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
