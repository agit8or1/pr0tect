"""Render one inventory snapshot without scripts, remote assets or external links."""
import os
from html import escape
from pathlib import Path


def _table(headings, rows):
    labels = ''.join(f'<th scope="col">{heading}</th>' for heading in headings)
    body = ''.join('<tr>' + ''.join(f'<td>{escape(str(value))}</td>' for value in row)
                   + '</tr>' for row in rows)
    if not body:
        return '<p>No evidence recorded.</p>'
    return f'<div class="table"><table><thead><tr>{labels}</tr></thead><tbody>{body}</tbody></table></div>'


def _service(item):
    profile, review = item['profile'], item['review']
    status = 'Review' if review['issues'] else 'Recorded'
    color = 'red' if review['bypass'] == 'direct' else 'amber' if review['issues'] else 'teal'
    issues = ''.join(f'<li>{escape(text)}</li>' for text in review['issues'])
    scope = ' + '.join(s for s in ('public', 'private')
                       if any(x['scope'] == s for x in profile['listeners']))
    fields = [('Owner', 'owner'), ('Upstream', 'upstream'), ('Version source', 'version_source'),
              ('Last review', 'reviewed_on')]
    info = ''.join(f'<div><dt>{label}</dt><dd>{escape(profile.get(field, "Unknown"))}</dd></div>'
                   for label, field in fields)
    routes = _table(('Scope', 'Host', 'Port', 'Route', 'Owner evidence'),
                    ((x['scope'], x['host'], x['port'], x['via'], x.get('check', 'Unchecked'))
                     for x in profile['listeners']))
    builds = _table(('Instance', 'Product', 'Component', 'Build', 'Source', 'Observed UTC'),
                    ((x['instance'], x['product'], x['component'], x['build'], x['source'],
                      x['observed_at']) for x in profile['observations']))
    return f"""
    <details>
      <summary>
        <span><b>{escape(profile['service'])}</b><small>{escape(profile.get('hostname', 'No hostname'))}</small></span>
        <span>{escape(profile.get('product', 'Unknown'))}<small>{escape(scope or 'No listeners')}</small></span>
        <span class="reason">{escape(review['issues'][0] if issues else 'No inventory gaps flagged')}
          <small>Bypass · {escape(review['bypass'])}</small></span>
        <strong class="{color}">{status}</strong>
      </summary>
      <section>
        {f'<ul>{issues}</ul>' if issues else ''}
        <dl>{info}</dl>
        <h3>Listeners</h3>{routes}
        <h3>Version evidence</h3>{builds}
        <p>Revision {item['revision']} · {escape(item['saved_at'])} · {escape(item['author'])}
          <br>{escape(item['reason'])}</p>
      </section>
    </details>"""


def render(snapshot, *, demo=False):
    items = snapshot['services']
    reviews = [item['review'] for item in items]
    stats = [
        ('Services', len(items), 'blue'),
        ('Need review', sum(bool(r['issues']) for r in reviews), 'amber'),
        ('With a direct route', sum(r['bypass'] == 'direct' for r in reviews), 'red'),
        ('Bypass unknown', sum(r['bypass'] == 'unknown' for r in reviews), 'muted'),
    ]
    counters = ''.join(f'<div class="{color}"><span>{label}</span><b>{count}</b></div>'
                       for label, count, color in stats)
    ordered = sorted(items, key=lambda i: (i['review']['bypass'] != 'direct', not i['review']['issues']))
    rows = ''.join(_service(item) for item in ordered) or '<p>No services recorded yet.</p>'
    css = Path(__file__).with_name('report.css').read_text(encoding='utf-8')
    tenant = escape(snapshot['tenant'])
    certificate_rows = _table(('Service', 'Label', 'Protocol', 'Port', 'Purpose', 'Issuer',
                               'Expires UTC', 'Status', 'SHA-256'),
                              ((c['service'], c['label'], c['protocol'], c['port'] or '—',
                                c['purpose'], c['issuer'], c['expires'], c['status'], c['sha256'])
                               for c in snapshot.get('certificates', [])))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{tenant} · Service inventory · pr0tect</title>
<style>{css}</style>
</head>
<body>
<header><div><b>pr<span class="blue">0</span>tect</b> <span>Tenant / {tenant}</span>
<strong class="teal">{'Fictional lab' if demo else 'Offline snapshot'}</strong></div></header>
<main>
<div class="heading"><h1>Service inventory</h1><time>{escape(snapshot['as_of'])}</time></div>
<div class="metrics">{counters}</div>
<h2>Service profiles</h2>
<p>Open a service to review routes, version evidence and the latest change.</p>
<article>{rows}</article>
<h2>Certificate inventory</h2>
<p>Public certificates supplied for tracking. Deployment and verification are unknown.</p>
{certificate_rows}
<footer>Monitor mode only. These records describe declared routes. No traffic was inspected or blocked.</footer>
</main>
</body></html>
"""


def save_report(path, snapshot, *, demo=False):
    page = render(snapshot, demo=demo)
    # Render first and create exclusively so a typo cannot overwrite another file.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                   'w', encoding='utf-8') as output:
        output.write(page)


def render_review(item):
    """Display a saved or current review using only its original evidence."""
    title = escape(item['id'])
    owner = escape(item['tenant'] + ' / ' + item['service'])
    css = Path(__file__).with_name('report.css').read_text(encoding='utf-8')
    stats = [('Reviewed', 'reviewed', 'blue'), ('Earlier leads', 'leads', 'amber'),
             ('Unaffected build', 'unaffected', 'teal'), ('Unresolved', 'unknown', 'muted')]
    counters = ''.join(f'<div class="{color}"><span>{label}</span><b>{int(item[key])}</b></div>'
                       for label, key, color in stats)
    window = item['window']
    timeline = [('Requested UTC', window['start'] or 'All retained', window['end'] or 'At import'),
                ('Retained before import', window['retained_start'] or 'Unknown', window['retained_end'] or 'Unknown'),
                ('Checked', window['first_checked'] or 'Unknown', window['last_checked'] or 'Unknown')]
    observations = []
    for name, key in (('First', 'earliest'), ('Last', 'latest')):
        lead = item[key]
        if lead:
            observations.append((name, lead['at'], lead['method'], lead['route'], lead['status'],
                                 lead['profile_revision'], lead['policy_revision'] or 'Unknown'))
    decisions = [(k.capitalize(), d['status'], d['reason'], d['at']) for k, d in item['decisions'].items()]
    builds = [(v['instance'], v.get('package', 'Unknown'), v['build'], v['status'], v['reason'],
               v['source'], v['observed_at']) for v in item['instances']]
    paths = [(p['scope'], p['host'], p['port'], p['via'], p['status'], p['reason'])
             for p in item['coverage']['paths']]
    intervals = [(i['start'], i['end'], i['reason']) for i in window['intervals']]
    sources = [(f['source'], f['kind'].upper(), f['revision'], f['status'], f['received'], f['sha256'])
               for f in item['sources']]
    identity = escape(item.get('review_id', 'Unsaved review'))
    status = 'Saved snapshot' if 'review_id' in item else 'Current snapshot'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · {owner} · pr0tect</title><style>{css}</style></head>
<body><header><div><b>pr<span class="blue">0</span>tect</b><span>{owner}</span>
<strong class="blue">{status}</strong></div></header>
<main><div class="heading"><h1>{title}</h1><time>{escape(item['as_of'])}</time></div>
<div class="metrics">{counters}</div><article><p>{escape(item['conclusion'])}</p></article>
<h2>Service decisions</h2>{_table(('Question','Result','Evidence','As of UTC'), decisions)}
<h2>Advisory signals</h2><p>{escape(item['exploitation'])} · Vendor severity {escape(item['severity'])}
 · EPSS {escape(item['likelihood'])}</p>
<p>Withdrawals · {escape(', '.join(item['withdrawals']) or 'None reported')}</p>
<h2>Build evidence</h2>{_table(('Instance','Package','Build','Status','Reason','Source','Observed UTC'), builds)}
<h2>Listener coverage</h2>{_table(('Scope','Host','Port','Path','Result','Reason'), paths)}
<h2>Earlier activity</h2>{_table(('Boundary','UTC','Method','Route','Status','Profile','Policy'), observations)}
<h3>Time window</h3>{_table(('Scope','Start','End'), timeline)}
<p>Requested ends are exclusive. The import boundary excludes later events.</p>
<h3>Evidence gaps</h3>{_table(('Finding','Count'), item['gaps'].items())}
<p>Unavailable fields · {escape(', '.join(window['unavailable']) or 'None requested')}</p>
{_table(('Missing field','Requests'), window['missing_fields'].items()) if window['missing_fields'] else ''}
{_table(('Gap start','Gap end','Reason'), intervals) if intervals else ''}
<h2>Source revisions</h2>{_table(('Source','Format','Revision','Last check','Received UTC','SHA-256'), sources)}
<footer>Review · {identity}<br>Source snapshot only. Collection completeness remains unknown.</footer>
</main></body></html>"""


def save_review(path, item):
    page = render_review(item)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                   'w', encoding='utf-8') as output:
        output.write(page)
