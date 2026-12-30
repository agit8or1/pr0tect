#!/usr/bin/python3.13 -IB
"""udhcpc event hook. A changed or lost lease takes the dynamic uplink down."""
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess

import sys
import time

STATE=Path('/wanstate/wan.json')


def parse(env):
    a=ipaddress.IPv4Interface(env['ip']+'/'+env['subnet'])
    g=ipaddress.IPv4Address(env['router'].split()[0])
    seconds=int(env['lease'])
    if seconds<60 or g not in a.network:
        raise ValueError('Invalid lease')
    return dict(wanIP=str(a),gateway=str(g),expires=int(time.monotonic())+seconds)


def event(action,env):
    nic=env['interface']
    if not re.fullmatch('eth[0-9]+',nic):
        return
    new={}
    if action not in ('bound','renew','deconfig','nak'):
        return
    if action in ('bound','renew'):
        try:
            new=parse(env)
        except (ValueError,KeyError,IndexError):
            pass
    if STATE.exists():
        old=json.loads(STATE.read_text())
        if old.get('lost') or any(new.get(k)!=old.get(k) for k in ('wanIP','gateway')):
            new={'lost':True}
    if new:
        tmp=STATE.with_suffix('.tmp')
        tmp.write_text(json.dumps(new))
        tmp.replace(STATE)


if __name__=='__main__':
    if sys.argv[1]=='monitor':
        sys.path.insert(0,'/')
        import isolate
        nic,addr,gw,pid=sys.argv[2:]
        while True:
            try:
                d=json.loads(isolate.read(STATE,1024))
                if (d.get('wanIP')!=addr or d.get('gateway')!=gw or
                        d.get('expires',0)<=time.monotonic() or
                        Path('/proc',pid,'stat').read_text().split()[2]=='Z'):
                    break
            except (OSError,ValueError,TypeError,AttributeError,RecursionError):
                break
            time.sleep(1)
        subprocess.run(['/usr/bin/ip','link','set',nic,'down'],check=True,timeout=4)
    else:
        event(sys.argv[1],os.environ)
