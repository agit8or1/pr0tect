"""Reconcile slow request timing and signed rollback evidence for the shared lab."""
import json
from math import ceil, isfinite

from capacity_report import DOCS, LABELS, diagnostic_table

STAGES = ('dispatch_lag','before_inspection','inspection','upstream','other')
OVERLAPS = ('prior_audit_overlap','loop_overlap')


def require(condition):
    if not condition:
        raise ValueError('Inconsistent shared-lab evidence')


def tail_table(data):
    diagnostic_table(data)
    rows = data[1:]
    require(len({row['tail_sha256'] for row in rows})==1)
    lines = ['| Protocol | Inspection | Request | Slowest | Total | Dispatch lag | Before inspection | Inspector | Upstream | Other | Prior audit overlap | Timer overlap |',
             '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    mix = dict(read=4160,json=780,upload=260)
    for row in rows:
        require(row['instrumented'] is True and set(row['tail'])==set(mix))
        for kind,n in mix.items():
            item = row['tail'][kind]
            require(item['requests']==n and item['slowest']==ceil(n/100))
            means = item['mean_ms']
            require(set(means)=={'total',*STAGES,*OVERLAPS})
            require(all(type(v) in (int,float) and isfinite(v) and 0<=v<=means['total'] for v in means.values()))
            require(abs(means['total']-sum(means[k] for k in STAGES))<=.00301)
            require(means['prior_audit_overlap']<=means['before_inspection'])
            values = ' | '.join(f'{means[k]:.3f}' for k in ('total',*STAGES,*OVERLAPS))
            enabled = 'On' if row['inspection'] else 'Off'
            lines.append(f"| {LABELS[row['protocol']]} | {enabled} | {kind} | {item['slowest']} | {values} |")
    return '\n'.join(lines)


def recovery_table(rows):
    lines = ['| Background | Connections | Responses | Responses/s | Audit records | Lost | Gaps | Rollback to HTTP 200 |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    for protocol,row in zip(LABELS,rows,strict=True):
        require(row['protocol']==protocol and row['control']==[403,200])
        require(row['connections']==199 and row['observed']==row['background']+2==2602)
        require(row['lost']==row['gaps']==0 and 1300<=row['before']<=row['after']<row['observed'])
        require(0<row['rate']<=260 and 0<row['rollback_ms']<30000)
        lines.append(f"| {LABELS[protocol]} | {row['connections']} | {row['background']:,} | "
                     f"{row['rate']:.3f} | {row['observed']:,} | {row['lost']} | {row['gaps']} | "
                     f"{row['rollback_ms']:.3f} ms |")
    return '\n'.join(lines)


def load(name):
    return [json.loads(line) for line in (DOCS/name).read_text().splitlines()]


if __name__ == '__main__':
    print(tail_table(load('capacity-tail.jsonl')))
    print(recovery_table(load('rollback-load.jsonl')))
