"""Ordered first-hop monitoring. Serialized snapshots are for display only."""
import json
import subprocess
import sys
import time
from pathlib import Path

REPORT=Path('/run/gateways.json')


def select(active, samples):
    good=[i for i,n in enumerate(samples) if n>=2]
    if active is None:
        return good[0] if good else None
    if samples[active]<=-3:
        return good[0] if good else None
    return next((i for i in good if i<active and samples[i]>=4),active)


def probe(nic,gw):
    try:
        return (Path('/sys/class/net',nic,'carrier').read_text().strip()=='1' and
                subprocess.run(['arping','-q','-f','-c','1','-w','1','-I',nic,gw],
                    timeout=2,check=False).returncode==0)
    except (OSError,subprocess.TimeoutExpired):
        return False


def watch(links):
    active=0
    samples=[0]*len(links)
    history=[]
    while True:
        for i,(nic,gw) in enumerate(links):
            up=probe(nic,gw)
            samples[i]=min(99,max(0,samples[i])+1) if up else max(-99,min(0,samples[i])-1)
        choice=select(active,samples)
        if choice!=active:
            cmd=['/usr/bin/ip','route']
            cmd+=['del','default'] if choice is None else ['replace','default','via',links[choice][1],'dev',links[choice][0]]
            if subprocess.run(cmd,timeout=5).returncode==0:
                active=choice
                history=([time.strftime('%H:%M:%S UTC ',time.gmtime())+
                    ('No default route' if active is None else 'Default via '+links[active][0])]+history)[:16]
        tmp=REPORT.with_suffix('.new')
        tmp.write_text(json.dumps(dict(at=time.monotonic(),active=active,samples=samples,history=history)))
        tmp.replace(REPORT)
        time.sleep(3)


if __name__=='__main__':
    watch(json.loads(sys.argv[1]))
