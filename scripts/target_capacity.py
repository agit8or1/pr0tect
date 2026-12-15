"""Collect private paired measurements and worker recovery records for later review."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

from capacity_report import compare, within
from pr0tect.sizing import hardware
from review_build import ROOT, subject


def summary(rows, full):
    results=[]
    for label,baseline,observed,deltas in compare(rows, full=full):
        # A slow or resource-starved baseline can hide an excessive inspection cost.
        pair = (baseline, observed)
        limits = dict(latency=within(deltas), throughput=all(row['rate'] >= 250 for row in pair),
                      memory=all(row['peak_mib'] <= 4096 for row in pair),
                      cpu=all(0 <= row['cpu_pct_of_four'] <= 75 for row in pair))
        results.append(dict(pair=label,limits=limits,added_ms=list(map(str,deltas)),met=all(limits.values())))
    return dict(pairs=results,all_pairs_met=all(x['met'] for x in results))


def worker_comparison(rows):
    """Compare identical offered workloads. Positive numbers mean more at 40 workers."""
    if len(rows)!=3 or [row['workers'] for row in rows[1:]]!=[10,40]:
        raise ValueError('Missing worker measurements.')
    environment, first, last = rows
    if (environment['journal'],environment['synchronous'],environment['warm']) != ('WAL','FULL',4):
        raise ValueError('Unexpected audit or warm-up settings.')
    cpus = environment['gateway_cpus']+[environment['origin_cpu']]+environment['client_cpus']
    if len(cpus)!=len(set(cpus)) or not environment['gateway_cpus'] or len(environment['client_cpus'])!=2:
        raise ValueError('Expected separate CPU assignments.')
    for row in (first,last):
        n = row['workers']
        if ((row['connections'],row['offered'],row['seconds'],row['requests'])!=(400,400,20,8000)
                or row['connections_by_worker']!=[400//n]*n
                or row['committed_by_worker']!=[8000//n]*n
                or any(row[k] for k in ('write_errors','rejected','gaps','findings'))):
            raise ValueError('Incomplete worker distribution, inspection or audit.')
        if (not 0 <= row['on_time'] <= 8000 or not 20 <= row['elapsed'] < float('inf')
                or not 0 < row['rate'] <= 400 or abs(8000/row['elapsed']-row['rate'])>.00051
                or not all(0 < row[k] < float('inf') for k in ('summed_peak_mib','cpu_seconds'))
                or set(row['ms']) != {'read','json','upload'}):
            raise ValueError('Invalid worker resource or timing data.')
        for series in (row['start_lag_ms'],*row['ms'].values()):
            if len(series)!=3 or not 0 <= series[0] <= series[1] <= series[2] < float('inf'):
                raise ValueError('Invalid worker latency percentiles.')
    delta = {k:round(last[k]-first[k],3) for k in ('rate','cpu_seconds','summed_peak_mib','on_time')}
    delta['ms'] = {kind:[round(b-a,3) for a,b in zip(first['ms'][kind],last['ms'][kind])]
                   for kind in first['ms']}
    return dict(workers=[10,40],percentiles=[50,95,99],delta_40_minus_10=delta,
                gateway_cpus=len(environment['gateway_cpus']),commits_per_trial=8000)


def run(mode, output):
    limits=hardware()
    family=subprocess.check_output(['systemd-detect-virt'],text=True).strip()
    if not limits or family not in ('kvm','microsoft','vmware','xen','amazon'):
        raise ValueError('Use an isolated VM with measurable CPU and memory limits.')
    workers=mode=='workers'
    if limits['cpu'] < (40 if workers else 6):
        raise ValueError('Need 40+ virtual CPUs for worker comparisons or six for the four-core local harness.')
    if os.geteuid()==0:
        raise ValueError('Run unprivileged.')
    candidate=subject()
    output.mkdir(mode=0o700,parents=False,exist_ok=False)
    report=dict(mode=mode,hardware=limits,family=family,kernel=platform.release(),started=int(time.time()),
                revision=candidate['revision'],package_sha256=candidate['package_sha256'],
                topology='single guest, separate processes',production_approved=False,artifacts={})
    def collect(name,*args):
        raw=output/(name+'.jsonl')
        with raw.open('xb') as stream:
            subprocess.run([sys.executable,*args],cwd=ROOT,env=dict(os.environ,PYTHONPATH=str(ROOT)),
                           check=True,timeout=18000,stdout=stream)
        report['artifacts'][raw.name]=hashlib.sha256(raw.read_bytes()).hexdigest()
        return [json.loads(line) for line in raw.read_text().splitlines() if line.strip()]
    if workers:
        runs=collect('scaling','scripts/worker_lab.py','--profile','many')
        report['comparison']=worker_comparison(runs)
        report['allocated_gateway_cpus']=report['comparison']['gateway_cpus']
        recovery, = collect('recovery','scripts/worker_recovery_lab.py')
        if not recovery['reopened']['policy_consistent'] or not recovery['reopened']['lifecycle_retained']:
            raise ValueError('Missing retained recovery evidence.')
        report['recovery']=recovery
        subprocess.run([sys.executable,'scripts/worker_contract_lab.py'],cwd=ROOT,check=True,
                       env=dict(os.environ,PYTHONPATH=str(ROOT)),timeout=900)
        report['worker_contract']=True
    else:
        rows=collect('capacity','scripts/capacity_lab.py','--profile',mode)
        report.update(summary(rows,mode=='full'))
        report['dedicated_three_host_evidence']=False
    if subject()!=candidate:
        raise ValueError('Candidate changed during capture.')
    report['finished']=int(time.time())
    (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['short','full','workers'])
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    run(args.mode,args.output)
