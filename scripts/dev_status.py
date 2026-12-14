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
    pilot = [p for p in plan['phases'] if p['scope'] == 'pilot']
    items = [i for p in pilot for i in p['items']]
    if not items:
        raise ValueError('No pilot scope')
    later = sum(len(p['items']) for p in plan['phases'] if p['scope'] == 'future')
    return dict(schemaVersion=2, asOf=plan['asOf'], labels=LABELS, pilot=summarize(items), futureItems=later,
                workerScaling=summarize([i for p in plan['phases'] for i in p['items'] if i['id']=='F5-05']),
                phases={p['id']: summarize(p['items']) for p in plan['phases']})


PHASE_NAMES = {
    'P1': 'Inventory and access', 'P2': 'Web gateway and policies',
    'P3': 'Threat intelligence', 'P4': 'Rule validation',
    'P5': 'Enforcement and recovery', 'P6': 'Operations and release',
}


def chart(data, dark):
    bg, edge, ink, muted, blue, teal, highlight = (
        ('#0e1b2c', '#2b4158', '#f3f8ff', '#b7c9db', '#61adff', '#30d5bb', '#162b43') if dark else
        ('#ffffff', '#dce6f0', '#13253c', '#4e6179', '#1560d8', '#087e71', '#eef5ff'))
    pilot = data['pilot']
    phases = [(key, value) for key, value in data['phases'].items() if key.startswith('P')]
    height = 265 + 39 * len(phases)
    summary = ', '.join(f'{label} {value}%' for label, value in zip(LABELS, pilot['percentages']))
    blocked = pilot['blocked']
    warning = f"{blocked} open blocker" + ("s" if blocked != 1 else "")
    if blocked:
        summary += ". " + warning
    alt = [f"{key} development {row['percentages'][0]}%, validation {row['percentages'][1]}%"
           for key, row in phases]
    worker = data['workerScaling']['percentages']
    alt.append(f'Worker pool outside pilot, development {worker[0]}%, validation {worker[1]}%')
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="880" height="{height}" viewBox="0 0 880 {height}" '
        'role="img" aria-labelledby="t d" font-family="Helvetica, Arial, sans-serif">',
        '<title id="t">pr0tect · Web pilot progress</title>',
        f'<desc id="d">{escape(". ".join([summary, *alt]))}</desc>',
        f'<rect x="1" y="1" width="878" height="{height-2}" rx="15" fill="{bg}" stroke="{edge}"/>']

    def label(x, y, value, color=ink, size=17, weight=400, align='start'):
        svg.append(f'<text x="{x}" y="{y}" text-anchor="{align}" font-size="{size}" '
                   f'font-weight="{weight}" fill="{color}">{escape(value)}</text>')

    def bar(x, y, percent, color, overall):
        svg.append(f'<rect x="{x}" y="{y-10}" width="168" height="10" rx="5" fill="{edge}"/>')
        if percent:
            svg.append(f'<rect x="{x}" y="{y-10}" width="{1.68*percent:.2f}" height="10" rx="5" fill="{color}"/>')
        label(x+230, y+1, f'{percent}%', color if percent else muted, 20 if overall else 17, 700, 'end')

    label(26, 39, 'Web pilot progress', size=24, weight=700)
    if blocked:
        bg_warning, ink_warning = ('#3d2c13', '#facc71') if dark else ('#fff2d3', '#835000')
        svg.append(f'<rect x="350" y="15" width="180" height="32" rx="8" fill="{bg_warning}"/>')
        label(440, 37, warning, ink_warning, 16, 700, 'middle')
    label(853, 38, 'Updated ' + data['asOf'], muted, 16, align='end')
    label(26, 78, 'Phase', muted, weight=600)
    for x, value, color in [(354, 'Development', blue), (622, 'Validation', teal)]:
        label(x, 78, value, color, weight=700)
    svg.append(f'<rect x="12" y="90" width="856" height="46" rx="8" fill="{highlight}"/>')
    for index, (key, row) in enumerate([('overall', pilot), *phases]):
        y = 119 if not index else 123 + index * 39
        svg.append(f'<g id="{key}">')
        if index:
            label(26, y, key, muted, 16, 700)
            label(70, y, PHASE_NAMES.get(key, key))
        else:
            label(26, y, f"Overall · {pilot['items']} items", size=19, weight=700)
        for x, number, color in zip((354, 622), row['percentages'], (blue, teal)):
            bar(x, y, number, color, not index)
        svg.append('</g>')
    y = height-81
    svg.append('<g id="worker-scaling">')
    svg.append(f'<path d="M26 {y-32}H854" stroke="{edge}"/>')
    label(26, y, 'F5-05', muted, 16, 700)
    label(86, y, 'Worker pool · Outside pilot', size=17)
    for x, number, color in zip((354, 622), worker, (blue, teal)):
        bar(x, y, number, color, False)
    svg.append('</g>')
    svg.append(f'<path d="M26 {height-57}H854" stroke="{edge}"/>')
    for x, title, number in zip((26, 302), LABELS[2:], pilot['percentages'][2:]):
        label(x, height-22, title, muted)
        label(x+151, height-22, str(number)+'%', ink, 18, 700)
    label(853, height-22, f"{data['futureItems']} later items excluded", muted, 16, align='end')
    return '\n'.join(svg + ['</svg>', ''])


def phase_table(plan, data):
    lines = ['| Pilot phase | Dev | Test | Pilot ready | Production use |', '| --- | ---: | ---: | ---: | ---: |']
    for phase in plan['phases']:
        if phase['scope'] == 'pilot':
            key = phase['id']
            row = data['phases'][key]
            numbers = ' | '.join(f'{v}%' for v in row['percentages'])
            lines.append(f"| [{key}](ROADMAP.md#{key.lower()}) · {phase['title']} ({row['items']}) | {numbers} |")
    values = ' | '.join(f'**{v}%**' for v in data['pilot']['percentages'])
    lines += [f"| **Overall ({data['pilot']['items']} items)** | {values} |", '',
              f"Updated {data['asOf']} · {data['futureItems']} later items excluded · "
              '[Method](docs/DEVELOPMENT_STATUS.md) · [Machine-readable status](docs/dev-status.json)']
    return '\n'.join(lines)


def roadmap(plan, data, table):
    lines = ['# pr0tect roadmap', '', '<!-- Generated from docs/roadmap.json by scripts/dev_status.py -->', '',
             'The first pilot covers one web service in a lab. Additional synthetic fixtures test isolation and rollout. '
             'Phases P1 through P6 build on each other. Later tracks follow the pilot review. '
             'These are acceptance criteria, with no promised dates.', '',
             '[Overview](README.md) · [Feature plan](FEATURES.md) · [Scoring](docs/DEVELOPMENT_STATUS.md) · '
             '[Source inventory](docs/roadmap.json)', '', '## Pilot scope', '',
             'Dev and Test track implementation and validation. Pilot ready requires a recorded review. '
             'Production use requires separate field evidence. See the [pilot scenarios and targets](docs/PILOT.md).',
             '', table, '', '## Later work', '', 'Each later track needs its own compatibility and release review.', '']
    for p in plan['phases']:
        if p['scope'] == 'future':
            lines.append(f"- [{p['id']} · {p['title']}](#{p['id'].lower()}) ({len(p['items'])} items)")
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
        lines += ['', '[Back to pilot scope](#pilot-scope) · [Later work](#later-work)']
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
