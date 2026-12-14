"""Report all roadmap gaps and optionally run the isolated web rehearsal."""
import argparse
import json
import os
import subprocess
import sys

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


def exercise():
    commands = [
        ['scripts/dev_status.py','--check'],
        ['scripts/review_build.py'],
        ['-m','unittest','discover','-s','scripts'],
        ['scripts/pilot_lab.py'],
        ['scripts/recovery_load.py'],
        ['scripts/operations_lab.py'],
        ['scripts/health_lab.py'],
        ['-m','pr0tect','dns-demo'],
        ['-m','pr0tect','mail-demo'],
        ['-m','pr0tect','identity-demo'],
        ['-m','pr0tect','infrastructure-demo'],
        ['-m','pr0tect','rd-gateway-demo','--seconds','5','--udp'],
    ]
    for args in commands:
        print('Running',' '.join(args),file=sys.stderr,flush=True)
        subprocess.run([sys.executable,*args],cwd=ROOT,check=True,timeout=900,
                       env=dict(os.environ,PYTHONPATH=str(ROOT)),stdout=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--exercise',action='store_true',help='run isolated tests and rehearsals first')
    args = parser.parse_args()
    report = assess(json.loads((ROOT/'docs/roadmap.json').read_text(encoding='utf-8')))
    if args.exercise:
        try:
            exercise()
        except (OSError,subprocess.SubprocessError) as error:
            print('HOLD. Rehearsal failed.',error,file=sys.stderr)
            return 1
        report['exercise'] = 'completed'
    if args.json:
        print(json.dumps(report,indent=2))
    else:
        print(report['decision'], '· roadmap evidence as of',report['as_of'])
        for scope,counts in report['scopes'].items():
            print(scope,counts['open'],'open of',counts['total'],'·',counts['unstarted'],'unstarted')
        for row in report['open_items']:
            print(row['id'],row['name'],'·',', '.join(row['missing']))
        print('No installation or release is authorized by this report.')
    return 2 if report['open_items'] else 0


if __name__ == '__main__':
    sys.exit(main())
