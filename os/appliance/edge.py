"""Build 17 optional routing and isolation. Accept structured data only."""
import base64
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import time

import lan
import lease
import isolate
import sys
import sensor
import tunnels

IP='/usr/bin/ip'
KEY=Path('/boot/wg.key')
LEASE=Path('/wanstate/wan.json')
PRIVATE=[ip.IPv4Network(s) for s in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
check=lan.check


def obj(v,keys):
    check(type(v) is dict and set(v)==set(keys.split()),'Expected fields '+keys)


def number(v,low=1,high=65535):
    check(type(v) is int and low<=v<=high,'Invalid number')
    return v


def names(d):
    check(type(d) is dict and len(d)<=32,'At most 32 named entries')
    for n in d:
        check(type(n) is str and re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,23}',n),'Invalid name')
    return d.items()


def rows(a,key,count=32):
    result=a.get(key,[])
    check(type(result) is list and len(result)<=count,'Invalid '+key+' list')
    return result


def zones(c):
    a=c.get('advanced',{})
    z={'LAN':(c['lan'],c['lanIP'])}
    for v in a.get('vlans',[]):
        z[v['name']]=(c['lan']+'.'+str(v['tag']),v['address'])
    if 'vpn' in a:
        z['VPN']=('wg0',a['vpn']['address'])
    for kind,(zone,device) in tunnels.DEV.items():
        if kind in a:z[zone]=(device,a[kind]['address'])
    return z


def net(value):
    check(type(value) is str,'Expected IPv4 CIDR')
    return ip.IPv4Network(value)


def sources(c,value,zone):
    subnet=ip.IPv4Interface(zones(c)[zone][1]).network
    if value.startswith('@'):
        members=c.get('aliases',{}).get(value[1:])
        check(members and all(net(x).subnet_of(subnet) for x in members),'Source alias must be inside its zone')
        return '@dst_'+value[1:]
    check(net(value).subnet_of(subnet),'Source outside zone')
    return str(net(value))


def reputation_entries(a):
    """Bounded manually reviewed WAN IPv4 lists; never accept raw nft syntax."""
    settings=a.get('ipBlock')
    if settings is None: return None
    obj(settings,'mode ingress egress')
    check(settings['mode'] in ('log','block'),'Choose observe or enforce')
    compiled={}
    for direction in ('ingress','egress'):
        items=settings[direction]
        check(type(items) is list and len(items)<=256,'At most 256 CIDRs per direction')
        networks=[]
        for x in items:
            n=net(x)
            check(n.prefixlen>0,'Do not blacklist the entire Internet')
            networks.append(n)
        check(len(set(networks))==len(networks),'Duplicate IP blacklist entry')
        networks=list(ip.collapse_addresses(networks))
        check(all(n.prefixlen for n in networks),'Combined blacklist covers the entire Internet')
        compiled[direction]=networks
    check(any(compiled.values()),'Enter at least one IP/CIDR')
    return settings['mode'],compiled


def reputation(c,rule,lines,links):
    block=reputation_entries(c.get('advanced',{}))
    if not block:return
    mode,items=block
    for direction,chain_fields in [('ingress',[('input','iifname','saddr'),('forward','iifname','saddr')]),
                                  ('egress',[('output','oifname','daddr'),('forward','oifname','daddr')])]:
        if not items[direction]:continue
        name='rep_'+direction
        values=', '.join(map(str,items[direction]))
        lines.append(f'add set inet protect {name} {{ type ipv4_addr; flags interval; elements = {{ {values} }}; }}')
        for link in links:
            for chain,dev,addr in chain_fields:
                expr=f'{dev} "{link["nic"]}" ip {addr} @{name}'
                # Counting precedes the log rate limiter; the drop is unconditionally applied
                # for every match, and never depends on the logging rate.
                rule(chain,expr+f' counter limit rate 5/second log prefix "p0rep-{direction}-{mode} "')
                if mode=='block':rule(chain,expr+' counter drop')


def validate(c,networks,mgmt):
    a=c.get('advanced',{})
    check(type(a) is dict and not set(a)-set('vlans vpn openvpn ipsec ports schedules paths weights dhcpWAN inspect records probes dnsBlock ipBlock'.split()),'Unknown advanced setting')
    check(type(a.get('dhcpWAN',False)) is bool,'Invalid WAN mode')
    reputation_entries(a)
    domains=set()
    for r in rows(a,'records'):
        obj(r,'name address')
        host=r['name']
        check(type(host) is str and len(host)<=150 and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,24}',host)
              and host not in domains and host!='gateway.home.arpa','Invalid or duplicate local hostname')
        check(c.get('dns') and any(lan.host(r['address']) in n for n in PRIVATE),'Local records require DNS and private IPv4')
        domains.add(host)
    blocked=a.get('dnsBlock',[])
    check(type(blocked) is list and len(blocked)<=128,'Use up to 128 DNS block suffixes')
    for host in blocked:
        check(type(host) is str and len(host)<=150 and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,24}',host)
              and not host.endswith('.home.arpa') and host!='home.arpa'
              and all(record!=host and not record.endswith('.'+host) for record in domains),
              'Invalid or conflicting DNS block suffix')
    check(len(set(blocked))==len(blocked) and (not blocked or c.get('dns')), 'DNS blocking requires a DNS upstream and unique suffixes')
    tags=set()
    used={'LAN','WAN','VPN','OVPN','IPSEC'}
    for v in rows(a,'vlans',16):
        obj(v,'tag address name relay')
        tag=number(v['tag'],1,4094)
        n=v['name']
        check(type(n) is str and re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,15}',n) and n not in used and tag not in tags,'Duplicate or invalid zone')
        tags.add(tag)
        used.add(n)
        check(not mgmt or mgmt[0]!=c['lan']+'.'+str(tag),'Management tag reserved')
        if v['relay']!='':
            target=lan.host(v['relay'])
            b=ip.IPv4Interface(c['lanIP'])
            check('dhcp' not in c and target in b.network and target not in (b.ip,b.network.network_address,b.network.broadcast_address),
                  'Relay requires an external server on untagged LAN and local DHCP off')
    if 'vpn' in a:
        v=a['vpn']
        obj(v,'address listen peers')
        port=number(v['listen'])
        check(port not in (53,67,68,8443) and all(r['external']!=port for r in c['forwards']),'Reserved VPN port')
        local=ip.IPv4Interface(v['address'])
        peers=rows(v,'peers')
        check(peers,'VPN requires a peer')
        keys=set()
        ips=set()
        for p in peers:
            obj(p,'public address')
            x=lan.host(p['address'])
            key=p['public']
            check(type(key) is str and len(key)==44 and re.fullmatch('[A-Za-z0-9+/]{43}=',key),'Invalid WireGuard public key')
            raw=base64.b64decode(key,validate=True)
            check(len(raw)==32 and any(raw) and raw not in keys and x in local.network and x not in ips
                  and x not in (local.ip,local.network.network_address,local.network.broadcast_address),'Duplicate or invalid peer')
            keys.add(raw)
            ips.add(x)
    tunnels.validate(c)
    for name,(dev,value) in zones(c).items():
        if name=='LAN':
            continue
        check(type(value) is str and '/' in value,'Use a zone address with prefix')
        z=ip.IPv4Interface(value)
        check(any(z.network.subnet_of(p) for p in PRIVATE) and z.ip not in (z.network.network_address,z.network.broadcast_address)
              and all(not z.network.overlaps(b) for b in networks)
              and (not mgmt or not z.network.overlaps(mgmt[1].network)),'Invalid or overlapping private zone')
        networks.append(z.network)
    for name,items in names(a.get('ports',{})):
        check(type(items) is list and 1<=len(items)<=32,'Invalid port group')
        for p in items:
            number(p)
    for name,s in names(a.get('schedules',{})):
        obj(s,'days start end')
        check(type(s['days']) is list and 1<=len(s['days'])<=7 and all(x in ('Sun','Mon','Tue','Wed','Thu','Fri','Sat') for x in s['days']),'Invalid UTC days')
        for t in (s['start'],s['end']):
            check(type(t) is str and re.fullmatch('(?:[01][0-9]|2[0-3]):[0-5][0-9]',t),'Invalid UTC time')
        check(s['start']<s['end'],'Split overnight rules at midnight')
    wans=[c['wan']]+[x['nic'] for x in c.get('backups',[])]
    if 'weights' in a:
        check(type(a['weights']) is dict and set(a['weights'])==set(wans) and len(wans)>1,'Set weights for every WAN')
        for v in a['weights'].values():
            number(v,1,100)
    for r in rows(a,'paths'):
        obj(r,'zone source dest wan')
        check(r['zone'] in zones(c) and r['wan'] in wans,'Unknown policy route interface')
        check(net(r['source']).subnet_of(ip.IPv4Interface(zones(c)[r['zone']][1]).network),'Policy source outside zone')
        net(r['dest'])
    if len({v['relay'] for v in a.get('vlans',[]) if v['relay']})>1:
        raise ValueError('Use one DHCP relay destination')
    targets=a.get('probes',{})
    devices={c['wan'],*(r['nic'] for r in c.get('backups',[]))}
    check(type(targets) is dict and (not targets or set(targets)==devices),'Set one probe address per WAN')
    for value in targets.values():
        target=lan.host(value)
        check(target.is_global and not target.is_multicast and not any(target in n for n in networks)
              and not (mgmt and target in mgmt[1].network),'Use a public off-link IPv4 probe')
    if 'inspect' in a:
        sensor.validate(a['inspect'],ip.IPv4Interface(c['lanIP']).network)


def match(c,r):
    a=c.get('advanced',{})
    src=r.get('zone','LAN')
    dst=r.get('to','WAN')
    check(src in zones(c) and dst in [*zones(c),'WAN'] and src!=dst,'Invalid zone pair')
    check(type(r.get('log',False)) is bool,'Invalid logging setting')
    check(dst=='WAN' or r.get('via','all')=='all','Inter-zone rule cannot select WAN')
    source=sources(c,r['source'],src)
    dest=r['dest']
    if dest.startswith('@'):
        check(dest[1:] in c.get('aliases',{}),'Unknown destination alias')
        dest='@dst_'+dest[1:]
    else:
        dest=str(net(dest))
    text=f'ip saddr {source} ip daddr {dest}'
    if r['proto']!='any':
        text+=' ip protocol '+r['proto']
    p=r['port']
    if p is not None:
        check(r['proto'] in ('tcp','udp'),'Only TCP/UDP have ports')
        if type(p) is str and p.startswith('@'):
            ports=a.get('ports',{}).get(p[1:])
            check(ports,'Unknown port alias')
            p='{ '+', '.join(map(str,sorted(set(ports))))+' }'
        else:
            number(p)
        text+=f" {r['proto']} dport {p}"
    if r.get('schedule','')!='':
        s=a.get('schedules',{}).get(r['schedule'])
        check(s,'Unknown schedule')
        days=dict(zip('Sun Mon Tue Wed Thu Fri Sat'.split(),'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split()))
        text+=' meta day { '+', '.join('"'+days[day]+'"' for day in s['days'])+' }'
        text+=' meta hour >= "'+s['start']+'" meta hour < "'+s['end']+'"'
    return text


def firewall(c,rule,links):
    tunnels.firewall(c,rule)
    a=c.get('advanced',{})
    if 'vpn' in a:
        v=a['vpn']
        addr=ip.IPv4Interface(v['address'])
        rule('forward',f'oifname != "wg0" ip daddr {addr.network} counter drop')
        rule('input',f'iifname "wg0" ip saddr {addr.network} ip daddr {addr.ip} icmp type {{ echo-request, echo-reply }} limit rate 5/second counter accept')
        rule('output',f'oifname "wg0" ip saddr {addr.ip} ip daddr {addr.network} icmp type {{ echo-request, echo-reply }} limit rate 5/second counter accept')
        rule('input',f"""iifname "{c['wan']}" ip daddr {ip.IPv4Interface(c['wanIP']).ip} udp dport {v['listen']} counter accept""")
        rule('output',f"""oifname "{c['wan']}" udp sport {v['listen']} counter accept""")
    for v in a.get('vlans',[]):
        if v['relay']:
            dev=zones(c)[v['name']][0]
            rule('input',f'iifname "{dev}" udp sport 68 udp dport 67 counter accept')
            rule('output',f'oifname "{dev}" udp sport 67 udp dport 68 counter accept')
            for chain,direction,field in [('input','iifname','saddr'),('output','oifname','daddr')]:
                rule(chain,f"""{direction} "{c['lan']}" ip {field} {v['relay']} udp sport 67 udp dport 67 counter accept""")
    z=zones(c)
    for name,(dev,addr) in z.items():
        subnet=ip.IPv4Interface(addr).network
        rule('forward',f'iifname "{dev}" ip saddr != {subnet} counter drop')
        for link in links:
            w=link['nic']
            rule('forward',f'iifname "{w}" ip saddr {subnet} counter drop')
            if name!='LAN':
                rule('forward',f'iifname "{w}" oifname "{dev}" ip daddr {subnet} ct direction reply ct state established,related counter accept')
                if c['nat']:
                    rule('post',f'oifname "{w}" ip saddr {subnet} counter masquerade')
    for i,r in enumerate(c['rules']):
        dev=z[r.get('zone','LAN')][0]
        dest=r.get('to','WAN')
        if dest!='WAN':
            targets=[z[dest][0]]
            rule('forward',f'iifname "{targets[0]}" oifname "{dev}" ct direction reply ct state established,related counter accept')
        else:
            targets=[x['nic'] for x in links if r.get('via','all') in ('all',x['nic'])]
        for out in targets:
            expr=f'iifname "{dev}" oifname "{out}" '+match(c,r)
            if r.get('log'):
                rule('forward',expr+f' limit rate 5/second log prefix "pr0tect-{i+1}-{r["action"]} "')
            rule('forward',expr+' counter '+r['action'])


def dhcp_rules(c,rule):
    rule('input',f"""iifname "{c['wan']}" udp sport 67 udp dport 68 counter accept""")
    rule('output',f"""oifname "{c['wan']}" udp sport 68 udp dport 67 counter accept""")


def cmd(*args,strict=True):
    return subprocess.run([IP,*args],check=strict,timeout=5,stderr=subprocess.DEVNULL)


def configure(c,writable,links):
    tunnels.start(c)
    a=c.get('advanced',{})
    for v in a.get('vlans',[]):
        dev=zones(c)[v['name']][0]
        cmd('link','add','link',c['lan'],'name',dev,'type','vlan','id',str(v['tag']))
        cmd('addr','add',v['address'],'dev',dev)
        cmd('link','set',dev,'up')
    if 'vpn' in a:
        v=a['vpn']
        if not KEY.exists():
            secret=subprocess.check_output(['wg','genkey'],timeout=5)
            with writable():
                with KEY.open('xb') as f:
                    f.write(secret)
                os.sync()
        cmd('link','add','wg0','type','wireguard')
        args=['wg','set','wg0','private-key',str(KEY),'listen-port',str(v['listen'])]
        for p in v['peers']:
            args+=['peer',p['public'],'allowed-ips',p['address']+'/32']
        subprocess.run(args,check=True,timeout=5)
        cmd('addr','add',v['address'],'dev','wg0')
        cmd('link','set','wg0','up')
    if c.get('backups') or a.get('probes'):
        for i,link in enumerate(links):
            table=str(800+i)
            nic=link['nic']
            cmd('route','add','table',table,'default','via',link['gateway'],'dev',nic,'onlink')
            cmd('route','add','table',table,'unreachable','default','metric','30000')
            cmd('rule','add','pref',table,'fwmark',table,'lookup',table)
            cmd('rule','add','pref',str(810+i),'oif',nic,'lookup',table)
    if a.get('paths') or c.get('backups'):
        # Return traffic may arrive through a policy WAN other than the main default.
        for link in links:
            Path('/proc/sys/net/ipv4/conf',link['nic'],'rp_filter').write_text('2')
        cmd('rule','add','pref','900','lookup','main','suppress_prefixlength','0')
        for i,r in enumerate(a.get('paths',[])):
            table=str(1000+i)
            link=next(w for w in links if w['nic']==r['wan'])
            cmd('route','add','table',table,'default','via',link['gateway'],'dev',r['wan'],'onlink')
            cmd('route','add','table',table,'unreachable','default','metric','30000')
            cmd('rule','add','pref',table,'iif',zones(c)[r['zone']][0],'from',r['source'],'to',r['dest'],'lookup',table)
    if a.get('weights'):
        Path('/proc/sys/net/ipv4/fib_multipath_hash_policy').write_text('1')
        import uplink
        uplink.balance([[x['nic'],x['gateway']] for x in links],a['weights'],list(range(len(links))))


def cleanup(c):
    tunnels.stop()
    if not c:
        return
    a=c.get('advanced',{})
    if c.get('backups') or a.get('probes'):
        for i in range(1+len(c.get('backups',[]))):
            cmd('rule','del','pref',str(800+i),strict=False)
            cmd('rule','del','pref',str(810+i),strict=False)
            cmd('route','flush','table',str(800+i),strict=False)
    if a.get('paths') or c.get('backups'):
        for nic in [c['wan']]+[x['nic'] for x in c.get('backups',[])]:
            path=Path('/proc/sys/net/ipv4/conf',nic,'rp_filter')
            if path.exists():
                path.write_text('1')
        cmd('rule','del','pref','900',strict=False)
        for i,_ in enumerate(a.get('paths',[])):
            cmd('rule','del','pref',str(1000+i),strict=False)
            cmd('route','flush','table',str(1000+i),strict=False)
    if a.get('weights'):
        Path('/proc/sys/net/ipv4/fib_multipath_hash_policy').write_text('0')
    for zone,(dev,_) in zones(c).items():
        if zone!='LAN':
            cmd('link','del',dev,strict=False)


def wireguard_peer_status(peers, handshakes, transfer, now):
    """Bounded, configured-peer-only telemetry; missing values stay unknown."""
    allowed = {p['public'] for p in peers}
    def parse(output, columns, ceiling):
        result = {}
        if len(output) > 65536:
            return result
        duplicates = set()
        for line in output.splitlines()[:128]:
            fields = line.split()
            if not fields or fields[0] not in allowed:
                continue
            key = fields[0]
            if key in result:
                duplicates.add(key)
            values = fields[1:]
            if len(values) != columns or any(not re.fullmatch(r'[0-9]{1,20}', v) for v in values):
                duplicates.add(key)
                continue
            numbers = tuple(map(int, values))
            if any(v > ceiling for v in numbers):
                duplicates.add(key)
                continue
            result[key] = numbers
        return {k: v for k, v in result.items() if k not in duplicates}
    hs = parse(handshakes, 1, max(0, int(now)+300))
    counts = parse(transfer, 2, 2**64-1)
    return [dict(publicKey=p['public'], address=p['address'],
                 lastHandshake=hs.get(p['public'], (None,))[0],
                 rx=counts.get(p['public'], (None,None))[0],
                 tx=counts.get(p['public'], (None,None))[1]) for p in peers]


def report(c):
    logs=subprocess.check_output(['dmesg'],timeout=4).decode(errors='replace')
    data={'traffic':[s[:450] for s in logs.splitlines() if re.search(r'pr0tect-\d+-(accept|drop) ',s)][-50:],
          'reputationEvents':[s[:450] for s in logs.splitlines() if re.search(r'p0rep-(ingress|egress)-(log|block) ',s)][-50:]}
    data['vpnEngines']={'wireguard':{'engine':Path('/usr/bin/wg').exists(),'configured':bool(c and 'vpn' in c.get('advanced',{}))},
                       'ipsec':{'engine':Path('/usr/lib/ipsec/charon').exists(),'configured':False},
                       'openvpn':{'engine':any(Path(n).exists() for n in ('/usr/bin/openvpn','/usr/sbin/openvpn')),'configured':False}}
    for kind,(_,device) in tunnels.DEV.items():
        proc=tunnels.PROCS.get(kind)
        configured=bool(c and kind in c.get('advanced',{}))
        running=bool(configured and proc and proc.poll() is None and Path('/sys/class/net',device).exists())
        data['vpnEngines'][kind].update(configured=configured,running=running)
        if configured:
            data['vpnEngines'][kind].update(tunnels.live_status(kind,c['advanced'][kind],running))
    if data['vpnEngines']['wireguard']['configured']:
        try:
            data['vpn']=subprocess.check_output(['wg','show','wg0','public-key'],text=True,timeout=4).strip()
            # Deliberately never use wg "dump" or "private-key", which may expose secrets.
            hs=subprocess.check_output(['wg','show','wg0','latest-handshakes'],text=True,timeout=4)
            transfer=subprocess.check_output(['wg','show','wg0','transfer'],text=True,timeout=4)
            data['vpnPeers']=wireguard_peer_status(c['advanced']['vpn']['peers'],hs,transfer,time.time())
            data['vpnEngines']['wireguard']['running']=True
        except (OSError,ValueError,subprocess.SubprocessError):
            data['vpnEngines']['wireguard']['running']=False
            data['vpnPeers']=wireguard_peer_status(c['advanced']['vpn']['peers'],'','',time.time())
    if c and c.get('advanced',{}).get('dhcpWAN'):
        data['lease'] = 0
        try:
            state = json.loads(isolate.read(LEASE, 1024))
        except (OSError, ValueError, RecursionError):
            return data
        now = time.monotonic()
        if lease.current(state, c['wanIP'], c['gateway'], now):
            data['lease'] = max(1, int(state['expires'] - now))
    return data


class WanLeaseUnavailable(ValueError):
    """No usable lease; distinct from runtime or privilege failures."""


def acquire(c):
    isolate.directory(LEASE.parent,isolate.CLIENT)
    LEASE.unlink(missing_ok=True)
    cmd('link','set',c['wan'],'up')
    p=subprocess.Popen(['udhcpc','-f','-n','-B','-p','/wanstate/pid','-t','4','-T','2','-i',c['wan'],'-O','router','-s','/wan-hook'],
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,preexec_fn=lambda:isolate.restrict(isolate.CLIENT))
    try:
        for _ in range(480):
            if p.poll() is not None:
                break
            if LEASE.exists():
                d=json.loads(isolate.read(LEASE,1024))
                if 'wanIP' in d:
                    check(isolate.check(p.pid,isolate.CLIENT),'Client privilege check failed')
                    addr=str(ip.IPv4Interface(d['wanIP']))
                    gw=str(ip.IPv4Address(d['gateway']))
                    check(lease.current(d, addr, gw, time.monotonic()), 'Invalid or expired WAN lease')
                    guard=subprocess.Popen([sys.executable,'-IBS','/lease.py','monitor',c['wan'],addr,gw,str(p.pid)],
                                           stdin=subprocess.DEVNULL,start_new_session=True)
                    return {'guard':guard,'client':p},dict(c,wanIP=addr,gateway=gw)
            time.sleep(.1)
        raise WanLeaseUnavailable('No valid WAN DHCP lease with subnet, router and lease time')
    except Exception:
        lan.stop(p)
        raise
