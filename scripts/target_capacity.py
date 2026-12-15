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
        if [r['workers'] for r in runs[1:]]!=[10,40]:
            raise ValueError('Missing worker measurements.')
        report['allocated_gateway_cpus']=len(runs[0]['gateway_cpus'])
        report['recovery']=collect('recovery','scripts/worker_recovery_lab.py')[0]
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
