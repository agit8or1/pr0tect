"""Evidence for service-specific virtual patches. Never infer protection from a reference."""
from collections import defaultdict
import time

from . import patches
from .intel_feeds import require


def assessment(owner):
    assets=owner.active_assets()
    services=owner.services()
    templates={t['cve']:t for t in owner.pack['rules'] if t['cve']}
    refs=defaultdict(list)
    for row in owner.app.settings.signatures.values():
        for code in row['cves']:
            refs[code].append(row['id'])
    grouped=defaultdict(list)
    for rule in owner.state['rules'].values():
        service=rule['service']
        if service in assets and rule['state']!='retired' and rule['binding']==assets[service]['binding']:
            grouped[service,rule['rule'].get('cve')].append(rule)
    customers=getattr(owner.app,'customers',None)
    enabled={name:bool(s.server and s.server.is_serving() and not owner.state['suspend']
                       and not (customers and customers.paused(s))) for name,s in services.items() if name in assets}
    for finding in owner.findings:
        service=finding['service']
        if service not in assets:
            continue
        cve=finding['cve']
        rules=grouped[service,cve]
        active=[r for r in rules if enabled[service] and r['state'] in ('monitor','block')]
        blocking=sum(r['state']=='block' for r in active)
        pending=sum(r['state']=='pending' for r in rules)
        mode=('block' if blocking else 'monitor' if active else 'pending' if pending else 'inactive' if rules else None)
        status=('Unknown' if finding['status']!='affected' else 'Partial' if blocking else
                'Detection only' if active else 'Pending' if pending else 'Uncovered')
        template=templates.get(cve)
        name=template['name'] if template else None
        yield dict(finding,template=name,validated=owner.validated(name),references=refs[cve],mode=mode,
                   risk=template['risk'] if template else '',route=', '.join(p for r in rules for p in patches.paths(r['rule'])) or None,
                   coverage=status,active=len(active),blocking=blocking,pending_rules=pending,
                   libraries=sorted({r['library'] for r in rules}),
                   tested=max((r['test']['tested'] for r in rules if r.get('test',{}).get('tested')),default=None),
                   changed=max((r.get('changed',r['created']) for r in rules),default=None))


def filters(row):
    if row['status']!='affected':
        yield 'unknown'
        return
    yield 'affected'
    if row['kev']:
        yield 'exploited'
        if not row['active']:
            yield 'kev_gap'
        if not row['blocking']:
            yield 'kev_open'
    if (row['score'] or 0)>=9:
        yield 'critical'
        if not row['active']:
            yield 'critical_gap'
    if row['pending_rules']:
        yield 'awaiting'
    if row['template']:
        yield 'available'
        if row['validated']:
            yield 'tested'
    if not row['active']:
        yield 'uncovered'
        if row['pending_rules']:
            yield 'review_pending'
        elif row['mode']=='inactive':
            yield 'inactive_check'
        elif row['template']:
            yield 'test_template'
    if row['mode']=='monitor':
        yield 'monitoring'
    yield 'partial' if row['blocking'] else 'gaps'
    if not row['template'] and not row['mode']:
        yield 'unmapped'


GROUPS='affected unknown critical exploited available partial gaps unmapped awaiting tested uncovered monitoring kev_gap kev_open critical_gap review_pending inactive_check test_template'.split()


def coverage_totals(rows):
    totals = dict.fromkeys(GROUPS, 0)
    gaps, exploited = set(), set()
    for row in rows:
        for key in filters(row):
            totals[key] += 1
            if key == 'uncovered':
                gaps.add(row['cve'])
            elif key == 'kev_gap':
                exploited.add(row['cve'])
    return dict(totals, gap_cves=len(gaps), gap_kevs=len(exploited))


def priorities(owner,query):
    group=query.get('group','affected')
    group={'missing':'gaps','kev':'exploited'}.get(group,group)
    offset=query.get('offset',0)
    term=query.get('term','')
    require(type(offset) is int and 0<=offset<=50000 and type(term) is str and len(term)<=120)
    require(group in GROUPS,'Choose an assessment filter.')
    term=term.strip().casefold()
    rows=[]
    total=0
    distinct=set()
    for row in assessment(owner):
        if query.get('service') and row['service']!=query['service']:
            continue
        if group not in filters(row):
            continue
        if term and term not in ' '.join(str(row.get(k,'')) for k in
            ('product','vendor','title','service','cve','coverage','libraries','route','source')).casefold():
            continue
        if offset<=total<offset+50:
            rows.append(row)
        distinct.add(row['cve'])
        total+=1
    return dict(rows=rows,total=total,distinct=len(distinct))


def changes(owner):
    cutoff=int(time.time())-604800
    rows=[x for x in owner.kev_events if x['at']>=cutoff]
    return rows


def kev_page(owner,d):
    offset=d.get('offset',0)
    require(type(offset) is int and offset>=0)
    rows=changes(owner)
    page=rows[offset:offset+50]
    codes={r['id'] for r in page}
    scope=defaultdict(list)
    for r in assessment(owner):
        if r['cve'] in codes:
            scope[r['cve']].append(dict(service=r['service'],coverage=r['coverage'],status=r['status']))
    return dict(rows=[dict(r,services=scope[r['id']]) for r in page],total=len(rows))


def categories(owner,query):
    """An inventory by worker, never a proof of effectiveness."""
    from .inventory import CATEGORIES,HINTS
    service=query.get('service')
    term=query.get('term','')
    require(type(term) is str and len(term)<=120)
    services=owner.services()
    require(service in services,'Select an HTTPS service.')
    item=services[service]
    pool=owner.pool_for(service)
    live=bool(item.server and item.server.is_serving() and not owner.app.customers.paused(item))
    ready=bool(live and pool and pool.manifest and pool.health()['ready'])
    baseline=set(CATEGORIES.values())|set(HINTS.values())|{
        'Deserialization','Authorization bypass','Authentication bypass','Session hijacking','Credential attacks',
        'Brute force','Password spraying','API abuse','GraphQL','Web shells','Malicious file uploads',
        'Known exploited vulnerabilities','Emerging attacks','TLS anomalies','DNS threats','Command and control',
        'Malicious IP addresses','Malicious domains','Exploit kits','Application flooding'}
    groups=defaultdict(dict)
    for rule in owner.app.settings.signatures.values():
        if rule['directive']=='SecRule':
            for name in rule['categories']:
                if name!='Control / unclassified':
                    groups[name][rule['id']]=rule
    accepted=set(pool.manifest['accepted_ids']) if ready else set()
    removed=set(pool.manifest.get('removed',[])) if ready else set()
    result=[]
    for name in sorted(baseline|groups.keys()):
        ids=groups[name]
        if term.casefold() not in (name+' '+' '.join(ids)).casefold():
            continue
        loaded=sorted(ids.keys()&accepted)
        result.append(dict(category=name,catalog=len(ids),loaded=len(loaded) if ready else None,
                           ids=loaded,removed=len(removed.intersection(loaded)) if ready else None))
    return dict(rows=result,ready=ready,service=service,
                policy=pool.manifest['settings'] if ready else {},version=pool.manifest['package'] if ready else None)
