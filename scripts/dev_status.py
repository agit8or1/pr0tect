"""Regenerate the public roadmap and progress reports. Standard library only."""
import argparse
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
                phases={p['id']: summarize(p['items']) for p in plan['phases']})


def chart(data, dark):
    bg, edge, ink, muted, blue, teal = (
        ('#0d1117', '#30363d', '#e6edf3', '#adbacc', '#60a5fa', '#2dd4bf') if dark else
        ('#ffffff', '#d0d7de', '#14243a', '#4b5d72', '#2563eb', '#0d9488'))
    pilot = data['pilot']
    info = f"{pilot['items']} pilot items · {data['futureItems']} later"
    alt = ', '.join(f'{label} {value}%' for label, value in zip(LABELS, pilot['percentages']))
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="880" height="268" viewBox="0 0 880 268" '
        'role="img" aria-labelledby="t d" font-family="Helvetica, Arial, sans-serif">',
        '<title id="t">pr0tect development status</title>',
        f'<desc id="d">{escape(info + ". " + alt)}</desc>',
        f'<rect x="1" y="1" width="878" height="266" rx="12" fill="{bg}" stroke="{edge}"/>',
        f'<text x="26" y="39" font-size="23" font-weight="700" fill="{ink}">First web pilot</text>',
        f'<text x="852" y="38" font-size="19" text-anchor="end" fill="{muted}">{info}</text>',
        f'<path d="M26 57H854" stroke="{edge}"/>']
    for n, (label, score) in enumerate(zip(LABELS, pilot['percentages'])):
        y = 91 + 48 * n
        color = (blue, teal, '#c4b5fd' if dark else '#6d28d9', ink)[n]
        svg += [
            f'<text x="26" y="{y}" font-size="21" fill="{ink}">{label}</text>',
            f'<rect x="293" y="{y-13}" width="470" height="12" rx="6" fill="{edge}"/>',
            f'<rect x="293" y="{y-13}" width="{score*4.7:.1f}" height="12" rx="6" fill="{color}"/>',
            f'<text x="852" y="{y}" font-size="23" text-anchor="end" font-weight="700" fill="{color}">{score}%</text>']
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
    outputs = {'README.md': readme, 'ROADMAP.md': roadmap(plan, data, table),
               'docs/dev-status.json': json.dumps(data, indent=2) + '\n',
               'docs/dev-status.svg': chart(data, False), 'docs/dev-status-dark.svg': chart(data, True)}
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
