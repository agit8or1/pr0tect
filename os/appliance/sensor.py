"""Passive LAN inspection. Only structured, approved templates become IDS alerts."""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import time
import lan

DIR=Path('/ids')
EVENTS=DIR/'eve.json'
check=lan.check
PROTOCOLS=('decoder','app-layer','dns','dhcp','http','http2','tls','ssh','smb','smtp','ftp','ntp','quic','stream')


def validate(x,subnet):
    check(type(x) is dict and {'assets','catalog','training','approved'}<=set(x)<={'assets','catalog','training','approved','protocols'},'Invalid inspection settings')
    for k in x:
        check(type(x[k]) is list and len(x[k])<=64,'Limit each inspection list to 64 entries')
    protocols=x.get('protocols',[])
    check(all(type(p) is str and p in PROTOCOLS for p in protocols) and len(set(protocols))==len(protocols),'Invalid protocol rule groups')
    def token(v):
        return type(v) is str and re.fullmatch('[a-z0-9_.-]{1,40}',v)
    for a in x['assets']:
        check(type(a) is dict and set(a)=={'host','product'} and token(a['product'])
              and lan.host(a['host']) in subnet and lan.host(a['host']) not in (subnet.network_address,subnet.broadcast_address),'Invalid LAN asset')
    for r in x['catalog']:
        check(type(r) is dict and set(r)=={'id','product','port','severity','exposed','exploited'}
              and token(r['product']) and token(r['id']) and type(r['port']) is int and 1<=r['port']<=65535,'Invalid service template')
    for r in x['training']:
        check(type(r) is dict and set(r)=={'severity','exposed','exploited','recommend'} and type(r['recommend']) is bool,'Invalid training example')
    for r in x['training']+x['catalog']:
        check(type(r['severity']) is int and 0<=r['severity']<=10 and type(r['exposed']) is bool
              and type(r['exploited']) is bool,'Invalid risk features')
    ids={r['id'] for r in x['catalog']}
    check(len(ids)==len(x['catalog']) and all(type(v) is str and v in ids for v in x['approved']),'Invalid or duplicate template ID')


def recommendation(r,training):
    if len(training)<3:
        return 'Insufficient examples'
    def distance(e):
        return ((e['severity']-r['severity'])/10)**2+(e['exposed']!=r['exposed'])+(e['exploited']!=r['exploited'])
    votes=sum(e['recommend'] for e in sorted(training,key=distance)[:3])
    return f'{votes}/3 votes for review'


def compile_alerts(x):
    rules=[]
    proposals=[]
    for i,r in enumerate(x['catalog']):
        hosts=sorted({a['host'] for a in x['assets'] if a['product']==r['product']})
        if not hosts:
            continue
        enabled=r['id'] in x['approved']
        proposals.append(dict(id=r['id'],matches=len(hosts),enabled=enabled,model=recommendation(r,x['training'])))
        if enabled:
            rules.append(f"""alert tcp any any -> [{','.join(hosts)}] {r['port']} (msg:"pr0tect service access {r['id']}"; flow:to_server; flags:S; sid:{9100000+i}; rev:1;)""")
    return rules,proposals


YAML="""%YAML 1.1
---
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
default-log-dir: /ids
default-rule-path: /
rule-files:
  - local.rules
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
logging:
  default-log-level: warning
  outputs:
    - console:
        enabled: yes
unix-command:
  enabled: no
detect:
  profile: low
stream:
  memcap: 24mb
  reassembly:
    memcap: 32mb
flow:
  memcap: 16mb
  prealloc: 1000
mpm-algo: ac
"""


def limit():
    resource.setrlimit(resource.RLIMIT_FSIZE,(4194304,4194304))


def startup_failure(returncode):
    """Bounded diagnostics without exposing child logs or weakening policy."""
    if returncode == -signal.SIGILL:
        return ('Suricata stopped with an illegal instruction. Inspect CPU compatibility '
                'and package integrity; inspection was not activated.')
    if returncode is None:
        return 'Suricata did not become ready before the startup deadline.'
    if returncode < 0:
        return f'Suricata exited on signal {-returncode}; inspection was not activated.'
    return f'Suricata exited before becoming ready (status {returncode}).'


def start(c):
    if not c or 'inspect' not in c.get('advanced',{}):
        return None
    x=c['advanced']['inspect']
    rules,_=compile_alerts(x)
    protocols=x.get('protocols',[])
    if not rules and not protocols:
        return None
    DIR.mkdir(mode=0o750,exist_ok=True)
    os.chown(DIR,65532,65532)
    EVENTS.unlink(missing_ok=True)
    groups=''.join('  - /etc/suricata/rules/'+p+'-events.rules\n' for p in protocols)
    config=YAML.replace('  - local.rules\n','  - local.rules\n'+groups)
    for path,data in [('/local.rules','\n'.join(rules)+'\n'),('/sensor.yaml',config)]:
        Path(path).write_text(data)
        os.chmod(path,0o644)
    args=['suricata','-c','/sensor.yaml','--init-errors-fatal','--runmode','single','--user','ids','--group','ids',
          '--pcap='+c['lan']]
    proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          start_new_session=True,preexec_fn=limit)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                break
            if EVENTS.is_file():
                try:
                    status = Path('/proc', str(proc.pid), 'status').read_text()
                except FileNotFoundError:
                    # The child may exit between the poll and procfs read.
                    break
                if re.search(r'^Uid:\s+65532\s+65532\s', status, re.M) and proc.poll() is None:
                    return proc
            time.sleep(.1)
        raise ValueError(startup_failure(proc.poll()))
    except Exception:
        lan.stop(proc)
        raise


def report(c,proc):
    x=c and c.get('advanced',{}).get('inspect')
    if not x:
        return {'state':'Disabled'}
    rules,proposals=compile_alerts(x)
    alive=proc and proc.poll() is None
    events=[]
    protocols=x.get('protocols',[])
    if (rules or protocols) and EVENTS.exists():
        fd=os.open(EVENTS,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            f.seek(max(0,os.fstat(fd).st_size-32768))
            for line in f.read(32768).splitlines():
                try:
                    e=json.loads(line)
                    events.append([str(e[k])[:48] for k in ('timestamp','src_ip','dest_ip','dest_port')]+[str(e['alert']['signature'])[:96]])
                except (ValueError,KeyError,TypeError,RecursionError):
                    continue
    return dict(state='Running' if alive else 'Stopped' if rules or protocols else 'No approved matches',protocolGroups=protocols,proposals=proposals,alerts=events[-24:],guards=candidates(c,events[-24:]) if alive else [])


def candidates(c,events):
    """Replay recent IDS observations against a proposed WAN-to-LAN service guard."""
    x=c.get('advanced',{}).get('inspect')
    if not x:
        return []
    result=[]
    for r in x['catalog']:
        if r['id'] not in x['approved'] or not recommendation(r,x['training']).startswith(('2/','3/')):
            continue
        for a in x['assets']:
            if a['product']!=r['product']:
                continue
            for _,source,dest,port,label in events:
                if label!='pr0tect service access '+r['id'] or dest!=a['host'] or port!=str(r['port']):
                    continue
                try:
                    addr=ip.IPv4Address(source)
                except ValueError:
                    continue
                if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
                    continue
                for f in c['forwards']:
                    if (f['proto']!='tcp' or f['host']!=dest or f['internal']!=r['port']
                            or addr not in ip.IPv4Network(f['source'])):
                        continue
                    match=(source,dest,port)
                    hits=sum(tuple(e[1:4])==match for e in events)
                    row=dict(template=r['id'],source=source,destination=dest,port=int(port),
                             replayHits=hits,otherEvents=len(events)-hits,seconds=120)
                    if row not in result:
                        result.append(row)
                    if len(result)>=16:
                        return result
    return result


def guard(c,proc,proposal):
    report_now=report(c,proc)
    check(report_now['state']=='Running' and proposal in report_now.get('guards',[]),'Stale or invalid IPS proposal')
    key='{source} . {destination} . {port}'.format(**proposal)
    subprocess.run(['nft','-f','-'],input='add element inet protect guarded { '+key+' timeout 120s }\n',
                   check=True,timeout=5,text=True)


def inventory(c):
    rows=[]
    if c:
        for nic in [c['lan']]+[c['lan']+'.'+str(v['tag']) for v in c.get('advanced',{}).get('vlans',[])]:
            data=subprocess.check_output(['/usr/bin/ip','-4','neigh','show','dev',nic],text=True,timeout=3)
            for line in data.splitlines():
                parts=line.split()
                if 'lladdr' in parts and parts[-1] in ('REACHABLE','STALE','DELAY','PROBE','PERMANENT'):
                    rows.append(dict(interface=nic,host=parts[0],mac=parts[parts.index('lladdr')+1],state=parts[-1]))
                    if len(rows)>=128:
                        return rows
    return rows
