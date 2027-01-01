"""IPv4 router. Only the supervisor applies generated commands."""
import storage, threat
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uplink
import lan, edge, sensor, guest_agent

SYS = Path('/sys/class/net')
FLAG = Path('/proc/sys/net/ipv4/ip_forward')
FILE = Path('/boot/router.json')
PRIVATE = [ip.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
MANAGEMENT_PRIVATE = (*PRIVATE, ip.IPv4Network('100.64.0.0/10'))


def attr(path):
    try: return path.read_text().strip()
    except OSError: return None


def physical_name(name):
    # Restrict names passed to nft/ip; allow predictable kernel NIC names.
    return re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,14}', name) is not None and name != 'lo'


def ports():
    return {p.name: mac for p in SYS.glob("*")
            if physical_name(p.name) and (p/'device').exists()
            and attr(p/'type') == '1'
            and (mac := attr(p/'address')) and re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',mac)}


def hardware_inventory():
    controllers=[]
    for p in sorted(Path('/sys/bus/pci/devices').glob('*')):
        cls=attr(p/'class')
        if not cls or not cls.startswith('0x02'): continue
        driver=p/'driver'
        # Virtio NICs can sit below a transport rather than directly under PCI.
        names=[n.name for n in SYS.glob("*") if (n/'device').exists()
               and p.name in (n/'device').resolve().parts]
        controllers.append(dict(pci=p.name,vendor=attr(p/'vendor'),device=attr(p/'device'),
                                driver=driver.resolve().name if driver.exists() else None,
                                interfaces=sorted(names)))
    disks=[]
    for p in sorted(Path('/sys/block').glob('*')):
        if not (p/'device').exists() or p.name.startswith(('loop','ram','sr')): continue
        size=attr(p/'size')
        disks.append(dict(name=p.name,model=attr(p/'device/model'),bytes=int(size)*512 if size and size.isdecimal() else None))
    return dict(controllers=controllers,disks=disks,platform=guest_agent.dmi(),
                cpu=os.cpu_count(), memory=attr(Path('/proc/meminfo')).splitlines()[0])



def interface_inventory():
    """Read-only physical adapter details, tolerating unavailable driver metrics."""
    def attr(path):
        try:
            return path.read_text().strip()
        except OSError:
            return None
    def number(path):
        value = attr(path)
        try:
            n = int(value)
            return n if n >= 0 else None
        except (TypeError, ValueError):
            return None
    current = {}
    try:
        raw = subprocess.check_output(['/usr/bin/ip', '-j', '-4', 'address', 'show'],
                                      text=True, timeout=5)
        for item in json.loads(raw):
            current[item['ifname']] = [str(ip.IPv4Interface(f"{a['local']}/{a['prefixlen']}"))
                                       for a in item.get('addr_info', []) if a.get('family') == 'inet']
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    stats = ('rx_bytes', 'tx_bytes', 'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped')
    def details(name):
        path=SYS/name
        flags=attr(path/'flags')
        up=bool(int(flags,16)&1) if flags else False
        carrier=number(path/'carrier') if up else None
        device=path/'device'
        driver=device/'driver'
        return dict(adminUp=up,carrier=carrier,
                    driver=driver.resolve().name if driver.exists() else None,
                    state=attr(path/'operstate') or 'unknown',
                    linkStatus=('Admin down' if not up else 'Link up' if carrier==1 else 'No carrier' if carrier==0 else attr(path/'operstate') or 'unknown'))
    return [dict(name=name, mac=mac, **details(name),
                 ipv4=current.get(name), speed=number(SYS/name/'speed'),
                 duplex=attr(SYS/name/'duplex'), mtu=number(SYS/name/'mtu'),
                 **{k:number(SYS/name/'statistics'/k) for k in stats})
            for name, mac in sorted(ports().items())]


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


def private_management_sources(iface):
    """All private/VPN networks minus the directly connected management subnet."""
    require(any(iface.network.subnet_of(n) for n in PRIVATE), 'Use a private management subnet')
    return tuple(sorted(part for block in MANAGEMENT_PRIVATE for part in
                        (block.address_exclude(iface.network) if iface.network.subnet_of(block) else (block,))))


def management_route(iface, gateway, sources):
    """Validate return paths; never create a default route or accept a public CIDR."""
    require(type(sources) is list and all(type(value) is str for value in sources),
            'Invalid management source networks')
    # Legacy profiles remain deliberately restricted to their saved sources.
    # Only the exact deterministic automatic private scope may exceed eight
    # entries (subtraction of a /30 from a /8 requires multiple prefixes).
    auto=private_management_sources(iface)
    require(len(sources)<=8 or sources==list(map(str,auto)), 'Invalid management source networks')
    require(type(gateway) is str, 'Invalid management gateway')
    if not gateway:
        require(not sources, 'A gateway is required for routed clients')
        return None, ()
    g=ip.IPv4Address(gateway)
    require(g in iface.network and g not in (iface.ip,iface.network.network_address,iface.network.broadcast_address),
            'Management gateway must be a different on-link host')
    allowed=MANAGEMENT_PRIVATE
    remote=[]
    for value in sources:
        require(type(value) is str,'Expected trusted IPv4 CIDR')
        n=ip.IPv4Network(value)
        require(any(n.subnet_of(a) for a in allowed) and not n.overlaps(iface.network)
                and not any(n.overlaps(x) for x in remote),
                'Use distinct off-link private or VPN CGNAT source CIDRs')
        remote.append(n)
    require(remote,'Routed management requires private source networks; save again in guided setup')
    return g,tuple(remote)


def wan_admin_source(value):
    require(type(value) is str,'Enter administrator source IPv4')
    source=ip.IPv4Network(value if '/' in value else value+'/32')
    require(source.prefixlen==32 and not (source.network_address.is_unspecified or
            source.network_address.is_loopback or source.network_address.is_multicast or
            source.network_address.is_link_local or source.network_address.is_reserved),
            'WAN temporary access requires one usable administrator IPv4 (/32)')
    return source


def wan_management(mgmt):
    return bool(mgmt and len(mgmt)>3 and mgmt[3]=='wan')


def mgmt_sources(mgmt):
    if wan_management(mgmt): return mgmt[2]
    remote=mgmt[2] if len(mgmt)>2 else ()
    if remote and remote==private_management_sources(mgmt[1]):
        # The automatic scope plus the local subnet covers these four ranges.
        # Render a compact equivalent ingress/egress rule set. Return routes
        # still exclude the on-link subnet to avoid diverting local traffic.
        return MANAGEMENT_PRIVATE
    return (mgmt[1].network,)+remote


def links(c):
    return [dict(nic=c['wan'],address=c['wanIP'],gateway=c['gateway'])]+c.get('backups',[])


def validate(c, nics, mgmt=None):
    require(type(c) is dict and set(c)-{'backups','static','dhcp','dns','aliases','advanced'}=={'wan','lan','wanIP','lanIP','gateway','nat','rules','forwards','macs'},
            'Unexpected configuration fields')
    w,l = c['wan'], c['lan']
    require(isinstance(w,str) and isinstance(l,str) and w!=l and w in nics and l in nics,
            'Choose separate WAN and LAN interfaces')

    a,b = address(c['wanIP']),address(c['lanIP'])
    require(any(b.network.subnet_of(n) for n in PRIVATE), 'Use a private LAN')
    require(not a.network.overlaps(b.network), 'WAN and LAN overlap')
    backups=c.get('backups',[])
    require(type(backups) is list and len(backups)<=3,'At most three standby WANs')
    devices=[l]
    networks=[b.network]
    for row in backups:
        require(type(row) is dict and set(row)=={'nic','address','gateway'},'Invalid backup WAN')
    for link in links(c):
        nic=link['nic']
        require(type(nic) is str and nic in nics and nic not in devices,'Each interface must be distinct')
        iface=address(link['address'])
        require(not any(n.overlaps(iface.network) for n in networks),'Connected networks must not overlap')
        require(type(link['gateway']) is str,'Invalid gateway')
        gw=ip.IPv4Address(link['gateway'])
        require(gw in iface.network and gw not in (iface.ip,iface.network.network_address,iface.network.broadcast_address),
                'Gateway must be a different on-link host')
        devices.append(nic)
        networks.append(iface.network)
    require(c['macs']=={i:nics[i] for i in devices} and len({nics[i] for i in devices})==len(devices),
            'Interface identity changed')
    if mgmt:
        require(not wan_management(mgmt),'Change network settings from private LAN or local console')
        m,addr=mgmt[:2]
        parent=m.split('.')[0]
        require(parent not in devices[1:], 'Management cannot use a WAN or a WAN trunk')
        if m==l:
            require(addr==b,'Keep the active LAN management address or use a separate console interface')
        else:
            require(all(not x.overlaps(addr.network) for x in networks),'Management subnet overlaps data interface')
    edge.validate(c,networks,mgmt)
    if mgmt and len(mgmt)>2:
        for remote in mgmt[2]:
            require(not any(remote.overlaps(x) for x in networks) and not any(remote.overlaps(address(z[1]).network) for z in edge.zones(c).values()),
                    "Routed management sources overlap a configured network. Use the local console for interface changes.")
    routes=c.get('static',[])
    require(type(routes) is list and len(routes)<=32,'At most 32 static routes')
    seen=set()
    for row in routes:
        require(type(row) is dict and set(row)=={'dest','via','nic'} and all(type(x) is str for x in row.values()),
                'Invalid route fields')
        require(row['nic'] in devices[1:],'Select a WAN for each static route')
        idx=devices.index(row['nic'])
        dst=ip.IPv4Network(row['dest'])
        via=ip.IPv4Address(row['via'])
        require(dst not in seen and dst.prefixlen and all(not dst.overlaps(n) for n in networks)
                and (not mgmt or all(not dst.overlaps(n) for n in mgmt_sources(mgmt))), 'Overlapping or duplicate route')
        require(via in networks[idx] and via not in (networks[idx].network_address,networks[idx].broadcast_address,
                address(links(c)[idx-1]['address']).ip),'Static next hop must be on link')
        seen.add(dst)
    lan.validate(c,mgmt)
    for row in c.get('dhcp',{}).get('reservations',[]):
        require(row['mac'].lower() not in {mac.lower() for mac in nics.values()},'Do not reserve a router MAC')
    aliases=c.get('aliases',{})
    require(type(aliases) is dict and len(aliases)<=32,'Use at most 32 aliases')
    for name,items in aliases.items():
        require(type(name) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,23}',name)
                and type(items) is list and 1<=len(items)<=32,'Invalid destination alias')
        for item in items:
            require(type(item) is str,'Expected CIDR')
            ip.IPv4Network(item)
    require(type(c['nat']) is bool, 'Invalid NAT setting')
    for key in ('rules','forwards'):
        require(type(c[key]) is list and len(c[key])<=64,'Maximum 64 entries per list')
    seen=set()
    for r in c['rules']+c['forwards']:
        require(type(r) is dict and r.get('proto') in ('tcp','udp','icmp','any'), 'Unknown protocol')
        require(type(r.get('source')) is str, 'Source CIDR required')
        if 'action' in r:
            require(r.get('via','all') in ['all']+devices[1:] and set(r)-{'via','zone','to','schedule','log'}=={'proto','source','dest','port','action'}
                    and r['action'] in ('accept','drop') and type(r['dest']) is str,'Check rule fields')
            edge.match(c,r)
        else:
            ip.IPv4Network(r['source'])
            require(r.get('via',w) in devices[1:] and set(r)-{'via'}=={'proto','source','external','host','internal'} and r['proto'] in ('tcp','udp')
                    and isinstance(r['host'],str), 'Invalid port mapping')
            host=ip.IPv4Address(r['host'])
            require(host in b.network and host not in (b.ip,b.network.network_address,b.network.broadcast_address),
                    'Choose a LAN host')
            k=r['proto'],port(r['external']),r.get('via',w)
            require(k not in seen and k[1]!=8443, 'Duplicate mapping or reserved maintenance port')
            seen.add(k)
            port(r['internal'])
    require(all('action' in r for r in c['rules']) and all('external' in r for r in c['forwards']),
            'Incorrect rule type')


def policy(c, mgmt, bootstrap=None, offline=False):
    lines=['add table inet protect','delete table inet protect','add table inet protect']
    def rule(chain, text):
        lines.append(f'add rule inet protect {chain} {text}')
    for chain in ('input','output','forward'):
        lines.append(f'add chain inet protect {chain} {{ type filter hook {chain} priority 0; policy drop; }}')
    if mgmt:
        n,a=mgmt[:2]
        require(physical_name(n.split('.')[0]) and ('.' not in n or re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,14}\.[1-9][0-9]{0,3}',n)),'Invalid NIC')
        if wan_management(mgmt):
            require(len(mgmt[2])==1 and wan_admin_source(str(mgmt[2][0]))==mgmt[2][0],'WAN recovery requires a single trusted client')
        for source in mgmt_sources(mgmt):
            rule('input',f'iifname "{n}" ip saddr {source} ip daddr {a.ip} tcp dport 8443 ct state new,established counter accept')
            rule('output',f'oifname "{n}" ip saddr {a.ip} ip daddr {source} tcp sport 8443 ct state established counter accept')
            # A router on the path may report a smaller MTU from a different
            # address than the client. Allow only conntrack-related IPv4 PTB
            # for this exact authorized management flow, not general ICMP.
            rule('input',f'iifname "{n}" ip daddr {a.ip} icmp type destination-unreachable icmp code 4 ct state related ct protocol tcp ct original ip saddr {source} ct original ip daddr {a.ip} ct original proto-dst 8443 counter accept')
            if not wan_management(mgmt):
                rule('input',f'iifname "{n}" ip saddr {source} ip daddr {a.ip} icmp type echo-request limit rate 5/second counter accept')
                rule('output',f'oifname "{n}" ip saddr {a.ip} ip daddr {source} icmp type echo-reply ct state established counter accept')
    if bootstrap:
        edge.dhcp_rules(bootstrap,rule)
    if c:
        if not offline:
            if c.get('advanced',{}).get('dhcpWAN'): edge.dhcp_rules(c,rule)
            edge.reputation(c,rule,lines,links(c))
        lan.policy(c,rule)
        if offline:
            rule('forward','counter drop')
            return '\n'.join(lines)+'\n'
        for nic,target in c.get('advanced',{}).get('probes',{}).items():
            rule('output',f'oifname "{nic}" ip daddr {target} icmp type echo-request counter accept')
            rule('input',f'iifname "{nic}" ip saddr {target} icmp type echo-reply ct state established counter accept')
        if c.get('backups'):
            lines.append('add chain inet protect steer { type filter hook prerouting priority mangle; }')
            lines.append('add chain inet protect track { type filter hook forward priority 10; }')
            for i,link in enumerate(links(c)):
                nic=link['nic']
                mark=800+i
                rule('steer',f'iifname "{nic}" ct direction original ct state new ct mark set {mark}')
                rule('track',f'oifname "{nic}" ct direction original ct state new ct mark set {mark}')
            for nic,_ in edge.zones(c).values():
                rule('steer',f'iifname "{nic}" ct mark != 0 meta mark set ct mark')
        for name,items in c.get('aliases',{}).items():
            values=', '.join(map(str,ip.collapse_addresses(ip.IPv4Network(x) for x in items)))
            lines.append(f'add set inet protect dst_{name} {{ type ipv4_addr; flags interval; elements = {{ {values} }}; }}')
        lines.extend(['add chain inet protect pre { type nat hook prerouting priority dstnat; }',
                      'add chain inet protect post { type nat hook postrouting priority srcnat; }'])
        rule('forward','ct state invalid counter drop')
        l=c['lan']
        b=address(c['lanIP'])
        if c.get('advanced',{}).get('inspect'):
            lines.append('add set inet protect guarded { type ipv4_addr . ipv4_addr . inet_service; flags timeout; timeout 120s; size 64; }')
            for link in links(c):
                rule('forward',f"""iifname "{link['nic']}" oifname "{l}" ct status dnat ip saddr . ip daddr . tcp dport @guarded counter drop""")
        edge.firewall(c,rule,links(c))
        for link in links(c):
            w=link['nic']
            a=address(link['address'])
            out=f'iifname "{l}" oifname "{w}" ip saddr {b.network}'
            inc=f'iifname "{w}" oifname "{l}" ip daddr {b.network}'
            rule('forward',f'iifname "{w}" ip saddr {b.network} counter drop')
            rule('forward',inc+' ct direction reply ct state established,related counter accept')
            rule('forward',out+' ct direction reply ct state established,related counter accept')
            for r in c['forwards']:
                if r.get('via',c['wan'])!=w:
                    continue
                p=r['proto']
                client=ip.IPv4Network(r['source'])
                rule('pre',f'''iifname "{w}" ip daddr {a.ip} ip saddr {client} {p} dport {r['external']} counter dnat ip to {r['host']}:{r['internal']}''')
                rule('forward',f'''iifname "{w}" oifname "{l}" ct status dnat ip saddr {client} ip daddr {r['host']} {p} dport {r['internal']} ct original proto-dst {r['external']} counter accept''')
            if c['nat']:
                rule('post',out.split(' ',2)[2]+' counter masquerade')
    rule('forward','counter drop')
    return '\n'.join(lines)+'\n'


def nft(c,mgmt,check=False,bootstrap=None,offline=False):
    commands=policy(c,mgmt,bootstrap,offline)
    subprocess.run(['nft']+(['-c'] if check else [])+['-f','-'],input=commands,text=True,check=True,timeout=10)
    return commands


def ipcmd(*args):
    subprocess.run(['ip',*args],check=True,timeout=6)


def routes(c,enable,mgmt,lan_only=False):
    if not c:
        return
    rows=[dict(nic=c['lan'],address=c['lanIP'])]
    if not lan_only: rows=links(c)+rows
    for row in rows:
        n=row['nic']
        if mgmt and n==mgmt[0]:
            continue
        if enable:
            ipcmd('addr','add',row['address'],'dev',n)
            ipcmd('link','set',n,'up')
        else:
            if not mgmt or n!=mgmt[0].split('.')[0]:
                ipcmd('link','set',n,'down')
            ipcmd('addr','flush','dev',n)
    if enable and not lan_only:
        ipcmd('route','add','default','via',c['gateway'],'dev',c['wan'])
        for r in c.get('static',[]):
            ipcmd('route','add',r['dest'],'via',r['via'],'dev',r['nic'])


def health():
    try:
        data=json.loads(uplink.REPORT.read_text())
        if time.monotonic()-data['at']<20:
            return data
    except (OSError,ValueError,KeyError):
        pass
    return None


class Router:
    def __init__(self,writable):
        self.writable=writable
        self.ids=self.client=None
        self.service=None
        self.monitor=None
        self.live=self.saved=self.mgmt=None
        self.until=0
        self.wan_pending=False
        self.revision=0
        self.events=[]
        self.switch(None)
        if FILE.exists():
            try:
                c=json.loads(FILE.read_bytes())
                if c:
                    validate(c,ports())
                    self.switch(c)
                    self.saved=self.live
            except Exception as e:
                self.note('Restore failed. Check saved NIC assignments: '+str(e))
                self.switch(None)

    def note(self,s):
        print(s,flush=True)
        self.events=([time.strftime('%H:%M:%S UTC ',time.gmtime())+s]+self.events)[:32]

    def switch(self,c):
        require(os.getpid()!=1 and Path('/version').is_file(),'Appliance runtime required')
        FLAG.write_text('0')
        lan.stop(self.client)
        lan.stop(self.ids)
        self.client=self.ids=None
        lan.stop(self.service)
        self.service=None
        if self.monitor:
            self.monitor.terminate()
            self.monitor.wait(timeout=6)
            self.monitor=None
        uplink.REPORT.unlink(missing_ok=True)
        FLAG.write_text('0')
        nft(None,self.mgmt)
        old,self.live=self.live,None
        self.wan_pending=False
        edge.cleanup(old)
        routes(old,False,self.mgmt)
        try:
            if c and c.get('advanced',{}).get('dhcpWAN'):
                nft(None,self.mgmt,bootstrap=c)
                try:
                    self.client,c=edge.acquire(c)
                    validate(c,ports(),self.mgmt)
                except edge.WanLeaseUnavailable:
                    # Basic deployments must retain a usable private LAN even
                    # if WAN is unplugged or the ISP supplies no valid lease.
                    # Do not activate advanced policy on an incomplete WAN.
                    a=c.get('advanced',{})
                    if c.get('backups') or c.get('static') or any(a.get(k) for k in
                        ('vlans','vpn','openvpn','ipsec','paths','probes','weights','inspect')):
                        raise
                    self.wan_pending=True
                    ipcmd('link','set',c['wan'],'down')
                    self.note('WAN DHCP unavailable. Private LAN only; forwarding disabled. Retry WAN from console.')
            routes(c,True,self.mgmt,lan_only=self.wan_pending)
            if c and not self.wan_pending:
                edge.configure(c,self.writable,links(c))
            nft(c,self.mgmt,offline=self.wan_pending)
            self.service=lan.start(c)
            self.ids=sensor.start(c) if not self.wan_pending else None
            if c and not self.wan_pending:
                FLAG.write_text('1')
                if c.get('backups') or c.get('advanced',{}).get('probes'):
                    pairs=[[r['nic'],r['gateway']] for r in links(c)]
                    self.monitor=subprocess.Popen([sys.executable,'-IB','/uplink.py',json.dumps(pairs),json.dumps(c.get('advanced',{}).get('weights')),json.dumps(c.get('advanced',{}).get('probes',{}))],
                        stdin=subprocess.DEVNULL,start_new_session=True)
            self.live=c
            self.revision+=1
        except Exception:
            lan.stop(self.client)
            lan.stop(self.ids)
            self.client=self.ids=None
            self.wan_pending=False
            edge.cleanup(c)
            lan.stop(self.service)
            self.service=None
            FLAG.write_text('0')
            nft(None,self.mgmt)
            routes(c,False,self.mgmt)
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

    def promote(self):
        require(not self.live and not self.until,'Disable routing before promotion')
        c=json.loads(FILE.with_suffix('.standby').read_bytes())
        validate(c,ports())
        self.switch(c)
        try:
            import select
            print('Type KEEP within 90 seconds to commit standby promotion',flush=True)
            if select.select([sys.stdin],[],[],90)[0] and input()=='KEEP':
                self.persist()
                return
        finally:
            if self.saved is not self.live:
                self.rollback()

    def state(self):
        def read(*args):
            return subprocess.check_output(args,text=True,timeout=5)[:48000]
        devices=interface_inventory()
        agent=getattr(self,'guest',None)
        platform=guest_agent.dmi()
        platform['agent']='Read-only agent running' if agent is not None and agent.poll() is None else 'Channel detected; agent unavailable' if guest_agent.channel() else 'No guest agent channel'
        return dict(storage=storage.status(),threat=threat.status(),platform=platform,hardware=hardware_inventory(),neighbors=sensor.inventory(self.live),software=Path('/software').read_text().splitlines(),edge=edge.report(self.live),inspection=sensor.report(self.live,self.ids),services=lan.status(self.service,self.live),health=health(),config=self.live,revision=self.revision,events=self.events,nics=devices,
                    mgmt=self.mgmt[0],address=str(self.mgmt[1]),managementSources=[str(n) for n in mgmt_sources(self.mgmt)],managementScope='wan-recovery' if wan_management(self.mgmt) else 'private',wanPending=self.wan_pending,forward=FLAG.read_text().strip()=='1',
                    remaining=max(0,int(self.until-time.monotonic()+0.99)),
                    routes=read('/usr/bin/ip','route'),policy=read('nft','-n','list','table','inet','protect'),
                    uptime=int(float(Path('/proc/uptime').read_text().split()[0])),
                    mem=Path('/proc/meminfo').read_text().splitlines()[:3])

    def rpc(self,q):
        op=q['op']
        if op=='state':
            return self.state()
        require(q['revision']==self.revision,'Configuration changed. Reload first.')
        if op=='standby':
            require(not self.live and not self.until and not self.saved,'Standby must have routing disabled')
            c=q['config']
            validate(c,ports(),self.mgmt)
            nft(c,self.mgmt,True)
            with self.writable():
                tmp=FILE.with_suffix('.new')
                tmp.write_text(json.dumps(c))
                os.sync()
                tmp.replace(FILE.with_suffix('.standby'))
            self.revision+=1
            self.note('Standby saved offline. Fence the original gateway before console promotion.')
        elif op in ('guard','unguard'):
            require(self.live and not self.until,'Require stable routing')
            if op=='guard':
                sensor.guard(self.live,self.ids,q['config'])
                self.note('Temporary IPS block '+str(q['config']))
            else:
                subprocess.run(['nft','flush','set','inet','protect','guarded'],check=True,timeout=5)
                self.note('Cleared temporary IPS blocks')
        elif op in ('preview','apply'):
            require(not self.until,'Resolve the pending change first')
            c=q['config']
            if type(c) is dict and type(c.get('advanced')) is dict and c['advanced'].get('dhcpWAN') and not c.get('wanIP'):
                c=dict(c,wanIP='192.0.2.2/30',gateway='192.0.2.1')
            if c is not None:
                validate(c,ports(),self.mgmt)
            compiled=nft(c,self.mgmt,True)
            if op=='preview':
                return dict(policy=compiled,inspection=sensor.compile_alerts(c['advanced']['inspect']) if c and 'inspect' in c.get('advanced',{}) else None)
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
