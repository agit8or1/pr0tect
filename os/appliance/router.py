"""Build 5 IPv4 router. Only the supervisor applies generated commands."""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import time

SYS = Path('/sys/class/net')
FLAG = Path('/proc/sys/net/ipv4/ip_forward')
FILE = Path('/boot/router.json')
PRIVATE = [ip.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]


def ports():
    return {p.name:(p/'address').read_text().strip() for p in SYS.iterdir()
            if re.fullmatch('eth[0-9]+', p.name)}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def port(n):
    require(type(n) is int and 1 <= n <= 65535, 'Port must be 1–65535')
    return n


def address(s):
    require(isinstance(s,str) and '/' in s, 'Use IPv4/prefix')
    a = ip.IPv4Interface(s)
    require(1 <= a.network.prefixlen <= 30 and a.ip not in
            (a.network.network_address, a.network.broadcast_address)
            and not (a.ip.is_loopback or a.ip.is_multicast or a.ip.is_reserved or a.ip.is_unspecified),
            'Invalid interface address')
    return a


def validate(c, nics, mgmt=None):
    require(type(c) is dict and set(c)=={'wan','lan','wanIP','lanIP','gateway','nat','rules','forwards','macs'},
            'Unexpected configuration fields')
    w,l = c['wan'], c['lan']
    require(isinstance(w,str) and isinstance(l,str) and w!=l and w in nics and l in nics,
            'Choose separate WAN and LAN interfaces')
    require(c['macs']=={i:nics[i] for i in (w,l)} and nics[w]!=nics[l], 'Interface identity changed')
    a,b = address(c['wanIP']),address(c['lanIP'])
    require(any(b.network.subnet_of(n) for n in PRIVATE), 'Use a private LAN')
    require(not a.network.overlaps(b.network), 'WAN and LAN overlap')
    if mgmt:
        require(mgmt[0] not in (w,l) and all(not x.network.overlaps(mgmt[1].network) for x in (a,b)),
                'Management requires a dedicated NIC and subnet')
    require(isinstance(c['gateway'],str), 'Gateway must be IPv4')
    gw = ip.IPv4Address(c['gateway'])
    require(gw in a.network and gw not in (a.ip,a.network.network_address,a.network.broadcast_address),
            'Use another host on the WAN as gateway')
    require(type(c['nat']) is bool, 'Invalid NAT setting')
    for key in ('rules','forwards'):
        require(type(c[key]) is list and len(c[key])<=64,'Maximum 64 entries per list')
    seen=set()
    for r in c['rules']+c['forwards']:
        require(type(r) is dict and r.get('proto') in ('tcp','udp','icmp','any'), 'Unknown protocol')
        require(type(r.get('source')) is str, 'Source CIDR required')
        src=ip.IPv4Network(r['source'])
        if 'action' in r:
            require(set(r)=={'proto','source','dest','port','action'} and r['action'] in ('accept','drop')
                    and type(r['dest']) is str and src.subnet_of(b.network), 'Check LAN source and action')
            ip.IPv4Network(r['dest'])
            if r['port'] is not None:
                require(r['proto'] in ('tcp','udp'), 'Only TCP/UDP have ports')
                port(r['port'])
        else:
            require(set(r)=={'proto','source','external','host','internal'} and r['proto'] in ('tcp','udp')
                    and isinstance(r['host'],str), 'Invalid port mapping')
            host=ip.IPv4Address(r['host'])
            require(host in b.network and host not in (b.ip,b.network.network_address,b.network.broadcast_address),
                    'Choose a LAN host')
            k=r['proto'],port(r['external'])
            require(k not in seen and k[1]!=8443, 'Duplicate mapping or reserved maintenance port')
            seen.add(k)
            port(r['internal'])
    require(all('action' in r for r in c['rules']) and all('external' in r for r in c['forwards']),
            'Incorrect rule type')


def policy(c, mgmt):
    lines=['add table inet protect','delete table inet protect','add table inet protect']
    def rule(chain, text):
        lines.append(f'add rule inet protect {chain} {text}')
    for chain in ('input','output','forward'):
        lines.append(f'add chain inet protect {chain} {{ type filter hook {chain} priority 0; policy drop; }}')
    if mgmt:
        n,a=mgmt
        require(re.fullmatch('eth[0-9]+',n),'Invalid NIC')
        rule('input',f'iifname "{n}" ip saddr {a.network} ip daddr {a.ip} tcp dport 8443 ct state new,established counter accept')
        rule('output',f'oifname "{n}" ip saddr {a.ip} ip daddr {a.network} tcp sport 8443 ct state established counter accept')
    if c:
        w,l=c['wan'],c['lan']
        a,b=address(c['wanIP']),address(c['lanIP'])
        out=f'iifname "{l}" oifname "{w}" ip saddr {b.network}'
        inc=f'iifname "{w}" oifname "{l}" ip daddr {b.network}'
        lines.extend(['add chain inet protect pre { type nat hook prerouting priority dstnat; }',
                      'add chain inet protect post { type nat hook postrouting priority srcnat; }'])
        rule('forward','ct state invalid counter drop')
        rule('forward',f'iifname "{w}" ip saddr {b.network} counter drop')
        rule('forward',inc+' ct direction reply ct state established,related counter accept')
        rule('forward',out+' ct direction reply ct state established,related counter accept')
        for r in c['rules']:
            s=f'''{out} ip saddr {ip.IPv4Network(r['source'])} ip daddr {ip.IPv4Network(r['dest'])}'''
            if r['proto']!='any':
                s+=' ip protocol '+r['proto']
            if r['port'] is not None:
                s+=f" {r['proto']} dport {r['port']}"
            rule('forward',s+' counter '+r['action'])
        for r in c['forwards']:
            p=r['proto']
            client=ip.IPv4Network(r['source'])
            rule('pre',f'''iifname "{w}" ip daddr {a.ip} ip saddr {client} {p} dport {r['external']} counter dnat ip to {r['host']}:{r['internal']}''')
            rule('forward',f'''iifname "{w}" oifname "{l}" ct status dnat ip saddr {client} ip daddr {r['host']} {p} dport {r['internal']} ct original proto-dst {r['external']} counter accept''')
        if c['nat']:
            rule('post',out.split(' ',2)[2]+' counter masquerade')
    rule('forward','counter drop')
    return '\n'.join(lines)+'\n'


def nft(c,mgmt,check=False):
    commands=policy(c,mgmt)
    subprocess.run(['nft']+(['-c'] if check else [])+['-f','-'],input=commands,text=True,check=True,timeout=10)
    return commands


def ipcmd(*args):
    subprocess.run(['ip',*args],check=True,timeout=6)


def routes(c,enable):
    if not c:
        return
    for role in ('wan','lan'):
        n=c[role]
        if enable:
            ipcmd('addr','add',c[role+'IP'],'dev',n)
            ipcmd('link','set',n,'up')
        else:
            ipcmd('link','set',n,'down')
            ipcmd('addr','flush','dev',n)
    if enable:
        ipcmd('route','add','default','via',c['gateway'],'dev',c['wan'])


class Router:
    def __init__(self,writable):
        self.writable=writable
        self.live=self.saved=self.mgmt=None
        self.until=0
        self.revision=0
        self.events=[]
        self.switch(None)
        if FILE.exists():
            try:
                c=json.loads(FILE.read_bytes())
                if c:
                    validate(c,ports())
                    self.switch(c)
                    self.saved=c
            except Exception as e:
                self.note('Restore failed. Check saved NIC assignments: '+str(e))
                self.switch(None)

    def note(self,s):
        print(s,flush=True)
        self.events=([time.strftime('%H:%M:%S UTC ',time.gmtime())+s]+self.events)[:32]

    def switch(self,c):
        require(os.getpid()!=1 and Path('/version').is_file(),'Appliance runtime required')
        FLAG.write_text('0')
        nft(None,self.mgmt)
        old,self.live=self.live,None
        routes(old,False)
        try:
            routes(c,True)
            nft(c,self.mgmt)
            if c:
                FLAG.write_text('1')
            self.live=c
            self.revision+=1
        except Exception:
            FLAG.write_text('0')
            nft(None,self.mgmt)
            routes(c,False)
            raise

    def rollback(self):
        self.until=0
        self.switch(self.saved)
        self.note('Restored committed policy')

    def persist(self):
        with self.writable():
            tmp=FILE.with_suffix('.tmp')
            tmp.write_text(json.dumps(self.live))
            os.sync()
            tmp.replace(FILE)
            os.sync()
        self.saved=self.live
        self.until=0
        self.note('Configuration committed')

    def state(self):
        def read(*args):
            return subprocess.check_output(args,text=True,timeout=5)[:48000]
        devices=[]
        for name,mac in sorted(ports().items()):
            path=SYS/name
            devices.append(dict(name=name,mac=mac,state=(path/'operstate').read_text().strip(),
                                **{k:int((path/'statistics'/k).read_text()) for k in ('rx_bytes','tx_bytes')}))
        return dict(config=self.live,revision=self.revision,events=self.events,nics=devices,
                    mgmt=self.mgmt[0],address=str(self.mgmt[1]),forward=FLAG.read_text().strip()=='1',
                    remaining=max(0,int(self.until-time.monotonic()+0.99)),
                    routes=read('ip','route'),policy=read('nft','-n','list','table','inet','protect'),
                    uptime=int(float(Path('/proc/uptime').read_text().split()[0])),
                    mem=Path('/proc/meminfo').read_text().splitlines()[:3])

    def rpc(self,q):
        op=q['op']
        if op=='state':
            return self.state()
        require(q['revision']==self.revision,'Configuration changed. Reload first.')
        if op in ('preview','apply'):
            require(not self.until,'Resolve the pending change first')
            c=q['config']
            if c is not None:
                validate(c,ports(),self.mgmt)
            compiled=nft(c,self.mgmt,True)
            if op=='preview':
                return dict(policy=compiled)
            try:
                self.switch(c)
            except Exception:
                self.rollback()
                raise
            self.until=time.monotonic()+120
            self.note('Trial applied. Confirm within 120 seconds.')
        elif op=='confirm' and time.monotonic()<self.until:
            self.persist()
        elif op=='rollback' and self.until:
            self.rollback()
        else:
            raise ValueError('No matching active trial')
        return self.state()
