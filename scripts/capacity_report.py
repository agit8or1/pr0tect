"""Validate the recorded short lab workload and render its paired observations."""
from decimal import Decimal
import json
from math import isfinite
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / 'docs'
LABELS = {'http/1.1': 'HTTP/1.1', 'h2': 'HTTP/2'}
LIMITS = (5, 5, 15, 15)
COLUMNS = ('Read p95', 'JSON p95', 'Read p99', 'JSON p99')


def load():
    return [json.loads(line) for line in (DOCS / 'session-capacity.jsonl').read_text().splitlines()]


def require(ok):
    if not ok:
        raise ValueError('Incomplete or inconsistent short capacity run')


def compare(data, *, compact=False, full=False):
    warm, rate, cores, memory, connections, seconds = ((5, 52, 2, 4, 40, 20) if compact
                                                       else (10, 260, 4, 8, 200, 30))
    if full:
        require(not compact)
        warm, seconds = 300, 900
    requests = rate * seconds
    meta, *rows = data
    require(meta['warm'] == warm and meta['offered'] == rate and len(rows) == 12)
    require(len(meta['gateway_cpus']) == cores and meta['address_space_gib'] == memory)
    require(meta['journal'] == 'WAL' and meta['synchronous'] == 'FULL')
    groups = {}
    for row in rows:
        state = row['inspection']
        key = (row['protocol'], row['trial'])
        require(isinstance(state, bool) and state not in groups.setdefault(key, {}))
        require(row['seconds'] == seconds and row['requests'] == row['observed'] == requests)
        require(row['connections'] == connections and row['gaps'] == (0 if state else requests))
        require(row['lost'] == row['errors'] == row['matches'] == 0)
        require(0 <= row['on_time'] <= requests and row['elapsed'] >= seconds)
        require(abs(row['rate'] - requests / row['elapsed']) < .00051)
        require(row['peak_mib'] > 0 and isfinite(row['peak_mib']) and row['cpu_seconds'] > 0)
        cpu = row['cpu_pct_of_two' if compact else 'cpu_pct_of_four']
        require(abs(cpu - (100/cores)*row['cpu_seconds']/row['elapsed']) < .0051)
        require(set(row['ms']) == {'read', 'json', 'upload'})
        for series in (row['start_lag_ms'], *row['ms'].values()):
            require(len(series) == 3 and 0 <= series[0] <= series[1] <= series[2] and isfinite(series[2]))
        groups[key][state] = row
    pairs = []
    for protocol, label in LABELS.items():
        for number in range(1, 4):
            pair = groups.get((protocol, number), {})
            require(len(pair) == 2)
            off, on = pair[False], pair[True]
            # Compare the captured thousandths exactly at the inclusive budget boundary.
            deltas = [Decimal(str(on['ms'][kind][i])) - Decimal(str(off['ms'][kind][i]))
                      for i in (1, 2) for kind in ('read', 'json')]
            pairs.append((f'{label}  /  {number}', off, on, deltas))
    return pairs


def within(deltas):
    return all(delta <= limit for delta, limit in zip(deltas, LIMITS, strict=True))


def chart(pairs):
    passed = sum(within(d) for *_, d in pairs)
    n = sum(a['requests']+b['requests'] for _, a, b, _ in pairs)
    rate = min(b['rate'] for _, a, b, _ in pairs)
    ink, muted, teal, amber = '#f1f5f9', '#acbfd3', '#57e3c2', '#ffbf71'
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="546" viewBox="0 0 960 546" role="img" aria-labelledby="title desc">',
           '<title id="title">Gateway capacity with 200 persistent TLS connections</title>',
           f'<desc id="desc">{n:,} verified replies. {passed} of six pairs met all four added latency limits. The table below the graphic gives the exact differences.</desc>',
           '<rect width="960" height="546" rx="18" fill="#0d1b2e"/>',
           '<g font-family="DejaVu Sans, sans-serif">']

    def label(x, y, value, size=15, color=ink, weight=400, anchor='start'):
        out.append(f'<text x="{x}" y="{y}" fill="{color}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}">{value}</text>')

    label(32, 38, 'PR0TECT    /    PHASE 6', 14, teal, 700)
    label(925, 38, 'SHARED LAB    /    30 s TRIALS', 14, muted, 600, 'end')
    label(32, 83, '200 persistent TLS connections', 30, ink, 700)
    for x, value, description in ((32, f'{n:,}', 'Verified responses'), (330, f'{rate:.3f}/s', 'Lowest rate with inspection'),
                                  (675, f'{passed} of 6', 'Pairs within latency limits')):
        label(x, 136, value, 25, ink, 700)
        label(x, 160, description, 15, muted)
    label(32, 207, 'Protocol / trial', 15, muted, 600)
    label(264, 207, 'Req/s on', 15, muted, 600, 'middle')
    for col, name in enumerate(COLUMNS):
        label(417+col*144, 207, name, 15, muted, 600, 'middle')
    for idx, (name, _, on, deltas) in enumerate(pairs):
        y = 221 + 41 * idx + (8 if idx > 2 else 0)
        label(32, y+24, name, 16, ink, 600)
        label(264, y+24, f"{on['rate']:.3f}", 16, teal if on['rate'] >= 250 else amber, 600, 'middle')
        for i, (delta, limit) in enumerate(zip(deltas, LIMITS)):
            x = 417+144*i
            color = teal if delta <= limit else amber
            out.append(f'<rect x="{x-68}" y="{y}" width="136" height="36" rx="6" fill="{color}" fill-opacity=".11"/>')
            label(x, y+24, f'{delta:+.3f}', 16, color, 600, 'middle')
    label(32, 505, 'Added milliseconds = inspection on minus off. Negative values indicate faster responses.', 15, muted)
    label(32, 529, 'Limits    250 req/s minimum    ·    p95 +5 ms    ·    p99 +15 ms', 15, muted)
    label(923, 529, 'Amber exceeds limit', 15, amber, 600, 'end')
    return '\n'.join(out + ['</g>', '</svg>', ''])


def paired_table(pairs):
    lines = ['| Protocol / trial | Rate off | Rate on | Read p95 | JSON p95 | Read p99 | JSON p99 | Latency |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |']
    for name, off, on, deltas in pairs:
        values = ' | '.join(f'{d:+.3f}' for d in deltas)
        verdict = 'Met' if within(deltas) else 'Miss'
        lines.append(f"| {name} | {off['rate']:.3f} | {on['rate']:.3f} | {values} | {verdict} |")
    return '\n'.join(lines)


def tables(pairs):
    lines = [paired_table(pairs)]
    lines.extend(['', '## Absolute timings', '',
                  'Each timing cell shows p50 / p95 / p99 in milliseconds. CPU is the process average as a percentage of four CPUs. RSS is the gateway process high-water mark in MiB, including warm-up.', '',
                  '| Protocol / trial | Inspection | Read | JSON | Upload | CPU | RSS |',
                  '| --- | --- | ---: | ---: | ---: | ---: | ---: |'])
    for name, off, on, _ in pairs:
        for row in (off, on):
            state = 'On' if row['inspection'] else 'Off'
            values = ' | '.join(' / '.join(f'{v:.3f}' for v in row['ms'][k]) for k in ('read','json','upload'))
            lines.append(f"| {name} | {state} | {values} | {row['cpu_pct_of_four']:.2f}% | {row['peak_mib']:.1f} |")
    return '\n'.join(lines)


def diagnostic_table(data):
    """Summarize a separate, instrumented 20-second pass without pooling study results."""
    meta, *rows = data
    require(meta['warm'] == 5 and meta['offered'] == 260 and len(rows) == 4)
    require(len({row['profile_sha256'] for row in rows}) == 1)
    lines = ['| Protocol | Inspection | Dispatch lag | Inspector | Upstream | Audit | Loop delay | Longest GC |',
             '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for row, (protocol, enabled) in zip(rows, ((p, flag) for p in LABELS for flag in [False, True])):
        require(row['protocol'] == protocol and row['inspection'] is enabled)
        require(row['seconds'] == 20 and row['connections'] == 200 and row['trial'] == 1)
        require(row['requests'] == row['observed'] == 5200 and row['gaps'] == (0 if enabled else 5200))
        require(row['errors'] == row['lost'] == row['matches'] == 0)
        stats = row['timing_ms']
        values = [row['start_lag_ms'][2]]
        for key in ('inspect', 'upstream', 'audit', 'event_loop'):
            record = stats[key]
            require(record['n'] == 5200 if key != 'event_loop' else record['n'] > 0)
            p50, p95, p99 = record['percentiles']
            require(0 <= p50 <= p95 <= p99 <= record['maximum'] and isfinite(record['maximum']))
            values.append(p99)
        fmt = ' | '.join(f'{v:.3f}' for v in values)
        gc = f"{stats['gc']['maximum']:.3f}" if 'gc' in stats else 'None'
        state = 'On' if enabled else 'Off'
        lines.append(f"| {LABELS[protocol]} | {state} | {fmt} | {gc} |")
    return '\n'.join(lines)


if __name__ == '__main__':
    pairs = compare(load())
    (DOCS / 'session-capacity.svg').write_text(chart(pairs))
    print(tables(pairs))
    print(diagnostic_table([json.loads(line) for line in (DOCS/'capacity-profile.jsonl').read_text().splitlines()]))
    compact = [json.loads(line) for line in (DOCS/'compact-capacity.jsonl').read_text().splitlines()]
    print(paired_table(compare(compact, compact=True)))
