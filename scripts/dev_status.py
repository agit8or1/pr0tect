"""Regenerate the public roadmap and progress reports. Standard library only."""
import argparse
import hashlib
import json
import re
from datetime import date
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
LABELS = ('Development', 'Testing and validation', 'Pilot readiness', 'Production use')
FIELDS = ('development', 'ci', 'lab', 'pilotApproved', 'production', 'blocked')
START = '<!-- generated:progress:start -->'
END = '<!-- generated:progress:end -->'


def validate(plan):
    date.fromisoformat(plan['asOf'])
    ids = set()
    for phase in plan['phases']:
        pid = phase['id']
        if pid in ids or phase['scope'] not in ('pilot', 'future') or not phase['items']:
            raise ValueError(f'Invalid or duplicate phase {pid}')
        ids.add(pid)
        for item in phase['items']:
            key = item['id']
            if key in ids or not re.fullmatch(re.escape(pid) + r'-[0-9]{2,}', key):
                raise ValueError(f'Invalid or duplicate item {key}')
            ids.add(key)
            if type(item['development']) is not int or item['development'] not in (0, 25, 50, 75, 100):
                raise ValueError(f'{key} needs a valid development grade')
            for field in FIELDS:
                if field != 'development' and type(item[field]) is not bool:
                    raise ValueError(f'{key} needs a boolean for {field}')
                if item[field] and not item['evidence'].get(field, '').strip():
                    raise ValueError(f'{key} needs evidence for {field}')
            if item['pilotApproved'] and not (item['lab'] and item['ci'] and item['development'] == 100):
                raise ValueError(f'{key} needs implementation, CI and lab evidence first')
            if item['production'] and not item['pilotApproved']:
                raise ValueError(f'{key} needs pilot approval before production credit')
            if not item['name'].strip() or not item['acceptance'].strip():
                raise ValueError(f'{key} needs a name and acceptance criterion')


def measures(item):
    ready = (item['development'] == 100 and item['ci'] and item['lab']
             and item['pilotApproved'] and not item['blocked'])
    return (item['development'], 50 * (item['ci'] + item['lab']),
            100 * int(ready), 100 * int(ready and item['production']))


def summarize(items):
    columns = zip(*(measures(i) for i in items))
    return dict(items=len(items), percentages=[sum(col) // len(items) for col in columns],
                blocked=sum(i['blocked'] for i in items))


def report(plan):
    phases = plan['phases']
    by_scope = {s: [p['id'] for p in phases if p['scope'] == s] for s in ('pilot', 'future')}
    if not by_scope['pilot']:
        raise ValueError('No pilot scope')
    # Roll up individual criteria once. Never average rounded percentages or count
    # a feature twice because its detail is visible under a track.
    pilot = [i for p in phases if p['scope'] == 'pilot' for i in p['items']]
    other = [i for p in phases if p['scope'] == 'future' for i in p['items']]
    details = {i['id']: dict(name=i['name'], **summarize([i])) for i in pilot
               if i['blocked'] or i['id'] in ('P1-10', 'P2-11', 'P2-12', 'P5-11', 'P6-13', 'P6-14')}
    details.update({i['id']: dict(name=i['name'], **summarize([i])) for i in other
                    if i['development'] or i['ci'] or i['lab'] or i['blocked']})
    return dict(schemaVersion=2, asOf=plan['asOf'], labels=LABELS,
                project=summarize(pilot + other), pilot=summarize(pilot),
                expansion=summarize(other), futureItems=len(other),
                workerScaling=summarize([i for i in other if i['id'] == 'F5-05']),
                groups=by_scope, titles={p['id']: p['title'] for p in phases}, features=details,
                phases={p['id']: summarize(p['items']) for p in phases})


PHASE_NAMES = {
    'P1': 'Inventory and access', 'P2': 'Web gateway and policies',
    'P3': 'Threat intelligence', 'P4': 'Rule validation',
    'P5': 'Enforcement and recovery', 'P6': 'Operations and release',
    'F1': 'Remote access and authentication', 'F4': 'MSP management and integrations',
    'F6': 'Optional intelligence exchange', 'F8': 'Certificate management',
}


def chart(data, dark):
    bg, edge, ink, muted, blue, teal, band, panel, warn, amber = (
        ('#0c1727', '#253b54', '#f0f6ff', '#adc2da', '#68b1ff', '#42d8ba',
         '#19334f', '#112339', '#3e301e', '#ffcc75') if dark else
        ('#ffffff', '#dce6f0', '#112740', '#506580', '#155fc9', '#007a68',
         '#e8f2ff', '#f4f8fc', '#fff3d9', '#814900'))
    total = data['project']
    rows = []
    for scope, key, heading in [('pilot', 'pilot', 'Web pilot'), ('future', 'expansion', 'Beyond the web pilot')]:
        if not data['groups'][scope]:
            continue
        rows.append(('section', key, heading, data[key]))
        for pid in data['groups'][scope]:
            rows.append(('track', pid, PHASE_NAMES.get(pid, data['titles'][pid]), data['phases'][pid]))
            for fid, value in data['features'].items():
                if fid.startswith(pid + '-'):
                    rows.append(('detail', fid, value['name'], value))

    sizes = dict(section=49, track=38, detail=33)
    height = 227 + sum(sizes[kind] for kind, *_ in rows) + 56
    count = total['blocked']
    warning = f"{count} open blocker" + ("s" if count != 1 else "")
    alt = [f"Project, {total['items']} items. " + ', '.join(
        f'{label} {value}%' for label, value in zip(LABELS, total['percentages']))]
    if count:
        alt.append(warning)
    for kind, key, name, metrics in rows:
        name = data['titles'].get(key, name)
        dev, test, *_ = metrics['percentages']
        state = ', blocked' if kind == 'detail' and metrics['blocked'] else ''
        alt.append(f'{key} {name}, development {dev}%, validation {test}%{state}')
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{height}" viewBox="0 0 1000 {height}" '
        'role="img" aria-labelledby="t d" font-family="Helvetica, Arial, sans-serif">',
        '<title id="t">pr0tect · Project progress</title>',
        f'<desc id="d">{escape(". ".join(alt))}</desc>',
        f'<rect x="1" y="1" width="998" height="{height-2}" rx="17" fill="{bg}" stroke="{edge}"/>']

    def label(x, y, value, color=ink, size=17, weight=400, align='start'):
        svg.append(f'<text x="{x}" y="{y}" text-anchor="{align}" font-size="{size}" '
                   f'font-weight="{weight}" fill="{color}">{escape(str(value))}</text>')

    def rect(x, y, w, h, color, radius):
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{color}"/>')

    def meter(x, y, width, height, percent, color):
        rect(x, y, width, height, edge, height // 2)
        if percent:
            rect(x, y, round(width * percent / 100, 2), height, color, height // 2)

    label(28, 44, 'Project progress', size=28, weight=700)
    label(264, 43, f"{total['items']} items across {len(data['phases'])} tracks", muted, 17)
    if count:
        rect(590, 17, 164, 34, warn, 9)
        label(672, 40, warning, amber, 17, 700, 'middle')
    label(972, 40, 'Updated ' + data['asOf'], muted, 16, align='end')

    svg.append('<g id="overall">')
    for i, (name, value, color) in enumerate(zip(
            ('Development', 'Validation', 'Pilot readiness', 'Production use'), total['percentages'],
            (blue, teal, ink, ink))):
        x = 18 + 244 * i
        rect(x, 68, 232, 111, panel, 10)
        label(x+16, 97, name, muted, 17, 600)
        label(x+15, 141, f'{value}%', color, 38, 700)
        meter(x+16, 157, 200, 7, value, color)
    svg.append('</g>')
    label(28, 211, 'Track', muted, 16, 700)
    label(399, 211, 'Items', muted, 16, 700, 'middle')
    label(458, 211, 'Development', blue, 16, 700)
    label(727, 211, 'Validation', teal, 16, 700)

    top = 227
    for kind, key, name, metrics in rows:
        h = sizes[kind]
        y = top + h//2 + 6
        section, detail = kind == 'section', kind == 'detail'
        ident = 'worker-scaling' if key == 'F5-05' else key
        svg.append(f'<g id="{escape(ident)}">')
        if section:
            rect(15, top+2, 970, h-4, band, 8)
            label(28, y, name, ink, 19, 700)
        elif detail:
            svg.append(f'<path d="M44 {y-19}v13h13" fill="none" stroke="{muted}" stroke-width="1.5"/>')
            label(68, y, key, muted, 15, 600)
            label(128, y, name, muted, 16)
            if metrics['blocked']:
                rect(358, y-18, 82, 25, warn, 6)
                label(399, y, 'Blocked', amber, 15, 700, 'middle')
        else:
            label(28, y, key, muted, 16, 700)
            label(68, y, name, ink, 17)
        if not detail:
            label(399, y, metrics['items'], ink if section else muted, 17, 700 if section else 400, 'middle')
        for x, value, color in zip((458, 727), metrics['percentages'], (blue, teal)):
            thickness = 6 if detail else 10
            meter(x, y-6-thickness//2, 184, thickness, value, color)
            label(x+245, y, f'{value}%', color if value else muted, 19 if section else 16 if detail else 17,
                  700 if value or section else 400, 'end')
        svg.append('</g>')
        top += h
    svg.append(f'<path d="M26 {top+7}H974" stroke="{edge}"/>')
    label(28, top+37, 'Each item counts once. Indented features are included in their track.', muted, 16)
    return '\n'.join(svg + ['</svg>', ''])


def phase_table(plan, data):
    lines = ['| Roadmap | Dev | Test | Pilot ready | Production use |', '| --- | ---: | ---: | ---: | ---: |']

    def summary(key, title):
        row = data[key]
        values = ' | '.join(f'**{v}%**' for v in row['percentages'])
        lines.append(f"| **{title} ({row['items']} items)** | {values} |")

    summary('project', 'Full project')
    for group, key, title in [('pilot', 'pilot', 'Web pilot'), ('future', 'expansion', 'Beyond the web pilot')]:
        if not data['groups'][group]:
            continue
        summary(key, title)
        for pid in data['groups'][group]:
            row = data['phases'][pid]
            values = ' | '.join(f'{v}%' for v in row['percentages'])
            lines.append(f"| [{pid}](ROADMAP.md#{pid.lower()}) · {data['titles'][pid]} ({row['items']}) | {values} |")
    lines += ['', f"Updated {data['asOf']} · [Method](docs/DEVELOPMENT_STATUS.md) · "
              '[Machine-readable status](docs/dev-status.json)']
    return '\n'.join(lines)


def roadmap(plan, data, table):
    lines = ['# pr0tect roadmap', '', '<!-- Generated from docs/roadmap.json by scripts/dev_status.py -->', '',
             'The first pilot covers one web service in a lab. Additional synthetic fixtures test isolation and rollout. '
             'Phases P1 through P6 build on each other. Tracks F1 through F8 cover the broader product. '
             'These are acceptance criteria, with no promised dates.', '',
             '[Overview](README.md) · [Feature plan](FEATURES.md) · [Scoring](docs/DEVELOPMENT_STATUS.md) · '
             '[Source inventory](docs/roadmap.json)', '', '<a name="pilot-scope"></a>', '', '## Project scope', '',
             'Dev and Test track implementation and validation. Pilot ready requires a recorded review. '
             'Production use requires separate field evidence. See the [pilot scenarios and targets](docs/PILOT.md).',
             '', table, '', '<a name="later-work"></a>', '', '## Product tracks', '', 'Each additional track needs its own compatibility and release review.', '']
    for p in plan['phases']:
        if p['scope'] == 'future':
            lines.append(f"- [{p['id']} · {p['title']}](#{p['id'].lower()}) ({len(p['items'])} items)")
    if plan.get('applianceSafetyRoadmap'):
        lines += ['', '## Appliance safety requirements (separate scope)', '',
                  '[OS hardening, failsafe boot and failsafe configuration changes]('
                  + plan['applianceSafetyRoadmap'] + ') — planned appliance RC gates, '
                  'not counted in the service gateway acceptance inventory.']
    lines += ['', '## Acceptance criteria', '',
              'Each row lists development, testing, pilot readiness and production use in that order. '
              'Evidence follows its phase when recorded. An open blocker suspends both readiness and production credit.']
    for p in plan['phases']:
        lines += ['', f'<a name="{p["id"].lower()}"></a>', '', f"## {p['id']} · {p['title']}", '', p["goal"], '',
                  '| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |', '| --- | --- | --- | --- |']
        notes = []
        for i in p['items']:
            scores = ' / '.join(f'{x}%' for x in measures(i))
            if i['blocked']:
                scores += ' (blocked)'
            lines.append(f"| {i['id']} | {i['name']} | {i['acceptance']} | {scores} |")
            notes += [f"- **{i['id']} ({k})** {v}" for k, v in i['evidence'].items() if v]
        lines += ['', f"**Exit criterion** · {p['gate']}"]
        if notes:
            lines += ['', '### Evidence for ' + p['id'], ''] + notes
        lines += ['', '[Back to project scope](#project-scope) · [Product tracks](#product-tracks)']
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='fail on stale output without writing')
    args = parser.parse_args()
    plan = json.loads((ROOT / 'docs/roadmap.json').read_text(encoding='utf-8'))
    validate(plan)
    data = report(plan)
    table = phase_table(plan, data)
    original = (ROOT / 'README.md').read_text(encoding='utf-8')
    if original.count(START) != 1 or original.count(END) != 1 or original.index(START) >= original.index(END):
        raise ValueError('README progress markers missing, duplicated or reversed')
    readme = original.split(START)[0] + START + '\n\n' + table + '\n\n' + END + original.split(END)[1]
    # Refresh the embedded image URLs even when a prior graphic remains cached.
    light, dark = chart(data, False), chart(data, True)
    tag = hashlib.sha256((light + dark).encode()).hexdigest()[:12]
    readme = re.sub(r'(docs/dev-status(?:-dark)?[.]svg)(?:[?]v=[a-f0-9]+)?', rf'\1?v={tag}', readme)
    outputs = {'README.md': readme, 'ROADMAP.md': roadmap(plan, data, table),
               'docs/dev-status.json': json.dumps(data, indent=2) + '\n',
               'docs/dev-status.svg': light, 'docs/dev-status-dark.svg': dark}
    stale = []
    for name, content in outputs.items():
        path = ROOT / name
        if not path.exists() or path.read_text(encoding='utf-8') != content:
            if args.check:
                stale.append(name)
            else:
                path.write_text(content, encoding='utf-8')
    if stale:
        raise SystemExit('Regenerate with python3 scripts/dev_status.py: ' + ', '.join(stale))


if __name__ == '__main__':
    main()
