"""Read-only tenant summary. Only explicitly selected fields may enter the export."""
from collections import defaultdict
from datetime import timedelta
from html import escape
import json
import os
from pathlib import Path

from .advisories import feeds, groups
from .offline import INVALID_STATUS
from .profile import FRESHNESS, Invalid, _utc
from .registry import assets
from .rollout import read_stage
from .store import stamp, utcnow
from .traffic import read_history
from .versions import assess

CHECK_INTERVAL = timedelta(days=7)
MAX_UPDATES = 100
CONTROL_NAMES = {'service':'Entire service', 'type':'Method and route', 'source':'Source', 'signature':'Signature'}
ACTIONS = {
    'direct': 'Review the direct route that bypasses the gateway.',
    'route': 'Verify the route for every declared listener.',
    'policy': 'Review the service and assign a monitored policy.',
    'inventory': 'Resolve incomplete or conflicting inventory.',
    'build': 'Refresh the software inventory and confirm package identities.',
    'advisory': 'Confirm version coverage against current vendor records.',
    'update': 'Review affected builds, apply vendor fixes and verify the result.',
    'certificate': 'Review certificate validity or renewal within 30 days.',
    'control': 'Check temporary controls and their release times.',
}


def _catalog(inventory, now):
    snapshots = feeds(inventory)
    vendors = [f for f in snapshots if f['kind'] == 'osv']
    incomplete = any(f['status'] in INVALID_STATUS or not f['succeeded'] or
                     not timedelta() <= now - _utc(f['succeeded']) <= CHECK_INTERVAL for f in vendors)
    state = 'unavailable' if not vendors else 'needs review' if incomplete else 'recently checked'
    index = defaultdict(dict)
    for advisory in groups(snapshots):
        for claim in advisory['claims']:
            if claim['kind'] == 'osv' and (not claim['withdrawn'] or advisory['conflict']):
                for pkg in claim['packages']:
                    index[pkg['ecosystem'], pkg['name']][advisory['id']] = advisory
    return index, state


def _updates(record, index, now):
    candidates, relevant, gaps = {}, defaultdict(set), set()
    observations = record['profile']['observations']
    if not observations:
        gaps.add('build')
    for item in observations:
        key = item.get('ecosystem'), item.get('package')
        if not key[1] or not timedelta() <= now - _utc(item['observed_at']) <= FRESHNESS:
            gaps.add('build')
        if key not in index:
            gaps.add('advisory')
        else:
            candidates.update(index[key])
            for advisory in index[key]:
                relevant[advisory].add((item['instance'], item['component']))
    affected, unresolved = [], []
    for key, advisory in candidates.items():
        status, _, decisions = assess(record, now, advisory)
        if status == 'affected':
            affected.append(key)
        relevant_decisions = [d for d in decisions if (d['instance'], d['component']) in relevant[key]]
        if not relevant_decisions or any(d['status'] == 'unknown' for d in relevant_decisions):
            unresolved.append(key)
    if unresolved:
        gaps.add('advisory')
    if affected:
        gaps.add('update')
    return dict(affected=len(affected), uncertain=len(unresolved),
                updates=sorted(affected)[:MAX_UPDATES], unresolved=sorted(unresolved)[:MAX_UPDATES]), gaps


def _controls(inv, service, now):
    # Reading a report must never acquire the gateway lock, expire or activate a rule.
    history = read_history(inv, service, 1)
    controls = []

    def add(name, deadline):
        if not deadline or _utc(deadline) > now:
            controls.append(dict(kind=name, until=deadline))

    if history:
        for hold in history[0]['active'].values():
            name = CONTROL_NAMES[hold['scope'].partition('-')[0]]
            add(name + (' trigger' if hold['armed'] else ' pause'), hold['expires'])
    _, stage = read_stage(inv, service)
    for field, name in [('lockdown','Lockdown'), ('approved','Approved restriction')]:
        if stage.get(field):
            add(name, stage[field]['expires'])
    mode = stage.get('mode')
    if mode in ('enforce', 'monitor'):
        expiry = stage['bundle']['data']['rule']['expires']
        if mode == 'enforce' and _utc(stage['until']) > now:
            end = min(expiry, stage['until'])
            add('Enforcement trial', end)
            if stage.get('exception'):
                add('Trial exception', min(end, stage['exception']['expires']))
        else:
            add('Monitor trial', expiry)
    return sorted(controls, key=lambda c: (c['until'] or 'Z', c['kind']))


def _service(inv, record, index, certificates, now):
    profile, review = record['profile'], record['review']
    service = profile['service']
    listeners = profile['listeners']
    public = sum(item['scope'] == 'public' for item in listeners)
    direct = sum(item['via'] == 'direct' for item in listeners)
    unknown = sum(item['via'] == 'unknown' or not item.get('check') for item in listeners)
    findings, actions = _updates(record, index, now)
    controls = _controls(inv, service, now)
    policy = None
    if inv._db.execute('SELECT 1 FROM policies WHERE tenant=? AND service=? LIMIT 1',
                       (inv.tenant, service)).fetchone():
        policy = inv.show(service, policy=True)
    if not policy:
        actions.add('policy')
    if direct:
        actions.add('direct')
    if unknown or not listeners:
        actions.add('route')
    if review['issues'] or not record['approved_sha256']:
        actions.add('inventory')
    if controls:
        actions.add('control')
    due = sum(c['status'] != 'current' for c in certificates)
    if due:
        actions.add('certificate')
    return dict(service=service, profile_revision=record['revision'],
                policy_revision=policy['revision'] if policy else None,
                monitor_rules=len(policy['policy'].get('custom_rules', ())) if policy else 0,
                public=public, listeners=len(listeners), direct=direct, unchecked=unknown,
                controls=controls, certificates=len(certificates), certificates_due=due,
                actions=[key for key in ACTIONS if key in actions], **findings)


def snapshot(inv):
    """Use a single SQLite snapshot, including permissions, versions and temporary controls."""
    with inv._db:
        inv._db.execute('BEGIN')
        inv.require(admin=True)
        now = utcnow()
        index, vendor_status = _catalog(inv, now)
        certs = defaultdict(list)
        for item in assets(inv):
            certs[item['service']].append(item)
        rows = [_service(inv, rec, index, certs[rec['profile']['service']], now)
                for rec in inv.snapshot()['services']]
        rows.sort(key=lambda r: (not r['direct'], not r['affected'], not r['actions'], r['service']))
        totals = dict(services=len(rows), exposed=sum(bool(r['public']) for r in rows),
                      direct=sum(bool(r['direct']) for r in rows),
                      unknown=sum(not r['listeners'] or bool(r['unchecked']) for r in rows),
                      updates=sum(r['affected'] for r in rows), controls=sum(len(r['controls']) for r in rows),
                      certificates_due=sum(r['certificates_due'] for r in rows))
        return dict(schema='pr0tect-client-v1', tenant=inv.tenant, as_of=stamp(now),
                    vendor_status=vendor_status, totals=totals, services=rows,
                    action_text={k:v for k,v in ACTIONS.items() if any(k in r['actions'] for r in rows)},
                    coverage='Declared routes only. Enforcement and patch installation remain unverified.')


def _ids(row, field, total):
    names = ', '.join(escape(x) for x in row[field])
    extra = row[total] - len(row[field])
    return names + (f' and {extra} more' if extra else '')


def _card(row):
    scope = ('Public' if row['public'] else 'Private' if row['listeners'] else 'Scope unknown')
    tag = 'direct' if row['direct'] else 'review' if row['actions'] else 'quiet'
    certs = f"{row['certificates_due']} of {row['certificates']}" if row['certificates'] else 'Untracked'
    actions = ''.join(f'<li>{escape(ACTIONS[key])}</li>' for key in row['actions'])
    details = []
    if row['affected']:
        details.append(f"<b>Affected builds</b> {_ids(row,'updates','affected')}")
    if row['uncertain']:
        details.append(f"<b>Needs verification</b> {_ids(row,'unresolved','uncertain')}")
    for control in row['controls']:
        details.append(f"<b>{escape(control['kind'])}</b> {escape(control['until'] or 'Manual release')}")
    policy = f"Monitor policy {row['policy_revision']}" if row['policy_revision'] else 'No policy'
    return f"""<article class="cr-service">
      <div class="cr-heading"><h3>{escape(row['service'])}</h3><span class="cr-tag {tag}">{scope}</span></div>
      <div class="cr-meta">Profile {row['profile_revision']} · {policy} · {row['monitor_rules']} custom rules</div>
      <div class="cr-facts">
        <div>Public routes<b>{row['public']} of {row['listeners']}</b></div>
        <div>Direct routes<b>{row['direct']}</b></div><div>Unchecked<b>{row['unchecked']}</b></div>
        <div>Certificates to review<b>{certs}</b></div>
      </div>
      {''.join('<div class="cr-detail">'+detail+'</div>' for detail in details)}
      {f'<ul>{actions}</ul>' if actions else '<p>No additional follow-up flagged in the available records.</p>'}
    </article>"""


def fragment(report):
    t = report['totals']
    stats = [('Services', 'services'), ('Public services','exposed'), ('Services with bypass','direct'),
             ('Update findings','updates'), ('Temporary controls','controls'), ('Certificates due','certificates_due')]
    lab = ' · Fictional lab' if report.get('lab') else ''
    tiles = ''.join(f'<div><strong>{t[key]}</strong><span>{title}</span></div>' for title, key in stats)
    rows = ''.join(_card(row) for row in report['services']) or '<p>No services recorded for this customer.</p>'
    return f"""<section class="clientSheet">
    <div class="cr-heading"><div><div class="cr-kicker">pr0tect &nbsp; / &nbsp; Customer report{lab}</div>
    <h2>{escape(report['tenant'])}</h2></div><time>{escape(report['as_of'].replace('T',' ').replace('Z',' UTC'))}</time></div>
    <div class="cr-tiles">{tiles}</div>
    <div class="cr-note"><b>Vendor data · {escape(report['vendor_status'])}</b>
    <p>{escape(report['coverage'])} Temporary controls reflect saved state. Verify them at the gateway.</p></div>
    {rows}
    <div class="cr-meta">Update findings count service and advisory pairs.
    Affected and unresolved findings can overlap across instances. Missing records do not establish safety.
    No certificate entry confirms deployment. All times are UTC.</div></section>"""


def document(report):
    css = Path(__file__).with_name('client_report.css').read_text(encoding='utf-8')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(report['tenant'])} · Customer report · pr0tect</title>
<style>{css}</style></head><body class="cr-standalone">{fragment(report)}</body></html>"""


def export(inv, path, format):
    report = snapshot(inv)
    if format not in ('json','html'):
        raise Invalid('Choose HTML or JSON.')
    data = document(report) if format == 'html' else json.dumps(report, sort_keys=True, indent=2)+'\n'
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as out:
        out.write(data)
    return dict(tenant=report['tenant'], as_of=report['as_of'], report=str(path.absolute()), totals=report['totals'])
