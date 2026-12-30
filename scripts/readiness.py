"""Report all roadmap gaps and optionally run the isolated web rehearsal."""
import argparse
import json
import os
import subprocess
import sys
import time

from dev_status import ROOT, validate


def assess(plan):
    validate(plan)
    groups = {'pilot': [], 'future': []}
    pending = []
    for phase in plan['phases']:
        if phase['scope'] not in groups:
            raise ValueError('Unknown roadmap scope')
        for item in phase['items']:
            groups[phase['scope']].append(item)
            gaps = []
            if item['development'] < 100:
                gaps.append('implementation')
            if not item['ci']:
                gaps.append('automated tests')
            if not item['lab']:
                gaps.append('target lab')
            if item['blocked']:
                gaps.append('open blocker')
            if gaps:
                pending.append(dict(id=item['id'],scope=phase['scope'],name=item['name'],missing=gaps,
                                    acceptance=item['acceptance'],blocker=item['evidence'].get('blocked')))
    if not all(groups.values()):
        raise ValueError('Both web and expansion criteria must be present')
    counts = {}
    for scope,items in groups.items():
        counts[scope] = dict(total=len(items),open=sum(r['scope']==scope for r in pending),
                             unstarted=sum(i['development']==0 for i in items),
                             awaiting_approval=sum(not i['pilotApproved'] for i in items))
    return dict(as_of=plan['asOf'],decision='HOLD' if pending else 'REVIEW REQUIRED',
                scopes=counts,open_items=pending)


# The first two steps establish that the input files and package are consistent.
# The remaining exercises each use independent synthetic state; a failure in one
# must not discard the outcomes of the others or turn a HOLD into a pass.
PREFLIGHT = (
    ('tracking', ('scripts/dev_status.py', '--check')),
    ('build', ('scripts/review_build.py',)),
)
REHEARSALS = (
    ('python-tests', ('-m', 'unittest', 'discover', '-s', 'scripts')),
    ('signed-pilot', ('scripts/pilot_lab.py',)),
    ('rollback-load', ('scripts/recovery_load.py',)),
    ('operations-recovery', ('scripts/operations_lab.py',)),
    ('https-outage', ('scripts/health_lab.py',)),
    ('dns', ('-m', 'pr0tect', 'dns-demo')),
    ('mail', ('-m', 'pr0tect', 'mail-demo')),
    ('identity', ('-m', 'pr0tect', 'identity-demo')),
    ('infrastructure', ('-m', 'pr0tect', 'infrastructure-demo')),
    ('rd-gateway-transport', ('-m', 'pr0tect', 'rd-gateway-demo', '--seconds', '5', '--udp')),
)


def run_step(name, args):
    row = dict(step=name, command=list(args))
    print('Running', ' '.join(args), file=sys.stderr, flush=True)
    started = time.monotonic()
    try:
        result = subprocess.run([sys.executable, *args], cwd=ROOT, check=False,
                                timeout=900, env=dict(os.environ, PYTHONPATH=str(ROOT)),
                                stdout=sys.stderr)
        row.update(status='passed' if result.returncode == 0 else 'failed',
                   exit_code=result.returncode)
    except subprocess.TimeoutExpired:
        row.update(status='timeout')
    except OSError:
        # No environment, command output or possibly sensitive exception details
        # are copied to the structured report.
        row.update(status='unavailable')
    row['elapsed_seconds'] = round(time.monotonic()-started, 3)
    if row['status'] != 'passed':
        print('Rehearsal step', name, row['status'], file=sys.stderr, flush=True)
    return row


def exercise():
    results = [run_step(*step) for step in PREFLIGHT]
    reason = None if all(row['status'] == 'passed' for row in results) else 'preflight failed'
    for name, args in REHEARSALS:
        if reason:
            results.append(dict(step=name, command=list(args), status='skipped', reason=reason))
            continue
        row = run_step(name, args)
        results.append(row)
        # A subprocess timeout may leave descendants on the runner. Do not
        # start another fixture while its cleanup cannot be confirmed.
        if row['status'] == 'timeout':
            reason = 'previous subprocess timed out; cleanup unconfirmed'
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--exercise',action='store_true',help='run isolated tests and rehearsals first')
    args = parser.parse_args()
    report = assess(json.loads((ROOT/'docs/roadmap.json').read_text(encoding='utf-8')))
    failed = False
    if args.exercise:
        steps = exercise()
        failed = any(row['status'] != 'passed' for row in steps)
        report['exercise'] = 'failed' if failed else 'completed'
        report['exercise_steps'] = steps
        if failed:
            report['decision'] = 'HOLD'
            print('HOLD. One or more rehearsal steps did not pass.', file=sys.stderr)
    if args.json:
        print(json.dumps(report,indent=2))
    else:
        print(report['decision'], '· roadmap evidence as of',report['as_of'])
        for scope,counts in report['scopes'].items():
            print(scope,counts['open'],'open of',counts['total'],'·',counts['unstarted'],'unstarted')
        for row in report['open_items']:
            print(row['id'],row['name'],'·',', '.join(row['missing']))
        if args.exercise:
            for row in report['exercise_steps']:
                print(row['step'], '·', row['status'],
                      ('· '+row['reason']) if 'reason' in row else '')
        print('No installation or release is authorized by this report.')
    return 1 if failed else 2 if report['open_items'] else 0


if __name__ == '__main__':
    sys.exit(main())
