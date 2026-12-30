"""Validated LAN-only DNS and DHCP service, managed by the appliance supervisor."""
import ipaddress as ip
from pathlib import Path
import re
import isolate
import subprocess
import time

LEASES=Path('/dhcp/lan.leases')
PID=Path('/run/lan.pid')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def host(value):
    check(type(value) is str,'Expected IPv4 address')
    return ip.IPv4Address(value)


def validate(c, management=None):
    a=ip.IPv4Interface(c['lanIP'])
    upstream=c.get('dns',[])
    check(type(upstream) is list and len(upstream)<=3,'Choose up to three DNS servers')
    local=[ip.IPv4Interface(c['wanIP'])]+[ip.IPv4Interface(x['address']) for x in c.get('backups',[])]
    for value in upstream:
        addr=host(value)
        check(not (addr in a.network or addr.is_loopback or addr.is_multicast or addr.is_reserved
                   or addr.is_link_local or int(addr)<2**24 or (management and addr in management[1].network)
                   or any(addr in (n.ip,n.network.broadcast_address,n.network.network_address) for n in local)),
              'DNS upstream must be a unicast host outside LAN and management')
    check(len(set(upstream))==len(upstream),'Duplicate DNS server')
    if 'dhcp' not in c:
        return
    d=c['dhcp']
    check(upstream,'Choose at least one upstream DNS server for DHCP')
    check(type(d) is dict and set(d)=={'start','end','minutes','reservations'},'Invalid DHCP settings')
    def client(value):
        addr=host(value)
        check(addr in a.network and addr not in (a.ip,a.network.network_address,a.network.broadcast_address),
              'Choose a usable LAN client address')
        return addr
    lo,hi=client(d['start']),client(d['end'])
    check(0<=int(hi)-int(lo)<512 and not lo<=a.ip<=hi,'Choose an ordered pool of up to 512 addresses excluding the router')
    check(type(d['minutes']) is int and 5<=d['minutes']<=10080,'Use a lease of 5 to 10080 minutes')
    rows=d['reservations']
    check(type(rows) is list and len(rows)<=64,'Use at most 64 reservations')
    macs,addresses=set(),set()
    for row in rows:
        check(type(row) is dict and set(row)=={'mac','address'},'Invalid reservation')
        mac=row['mac']
        check(type(mac) is str and re.fullmatch('(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',mac)
              and not int(mac[:2],16)&1 and mac!='00:00:00:00:00:00','Use a unicast MAC')
        addr=client(row['address'])
        check(not lo<=addr<=hi and mac.lower() not in macs and addr not in addresses,
              'Reservations must be unique and outside the dynamic pool')
        macs.add(mac.lower())
        addresses.add(addr)
    for row in c['forwards']:
        check(not lo<=host(row['host'])<=hi,'Keep NAT targets outside the dynamic pool')


def settings(c):
    validate(c)
    a=ip.IPv4Interface(c['lanIP'])
    services={}
    if c.get('dns'):
        rows=['server:', 'chroot: ""','directory: "/"','username: "lan"','pidfile: ""',
              'use-syslog: no','do-ip6: no','module-config: "iterator"',
              f'interface: {a.ip}',f'access-control: {a.network} allow',
              'hide-identity: yes','hide-version: yes','local-zone: "home.arpa." static',
              'local-zone: "test." nodefault',f'local-data: "gateway.home.arpa. 60 IN A {a.ip}"']
        rows+=['private-address: '+s for s in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','127.0.0.0/8')]
        for r in c.get('advanced',{}).get('records',[]):
            rows.append(f"""local-data: "{r['name']}. 60 IN A {r['address']}" """.strip())
        for domain in c.get('advanced',{}).get('dnsBlock',[]):
            rows.append(f'local-zone: "{domain}." always_nxdomain')
        rows+=['forward-zone:','name: "."','forward-first: no']
        rows+=['forward-addr: '+v for v in c['dns']]
        services['dns']=(['unbound','-d','-c','/run/dns.conf'],rows)
    if 'dhcp' in c:
        d=c['dhcp']
        rows=['interface '+c['lan'],'start '+d['start'],'end '+d['end'],
              'max_leases 512','lease_file '+str(LEASES),'pidfile /dhcp/server.pid','auto_time 2',
              f'opt subnet {a.netmask}',f'opt router {a.ip}',f'opt dns {a.ip}',
              'opt lease '+str(60*d['minutes']),'min_lease 60']
        rows+=['static_lease '+r['mac']+' '+r['address'] for r in d['reservations']]
        services['dhcp']=(['udhcpd','-f','/etc/dhcp.conf'],rows)
    relays=[v for v in c.get('advanced',{}).get('vlans',[]) if v['relay']]
    if relays:
        check(len({v['relay'] for v in relays})==1,'Use one DHCP server across relayed VLANs')
        args=['dhcp-helper','-d','-s',relays[0]['relay']]
        for v in relays:
            args+=['-i',c['lan']+'.'+str(v['tag'])]
        services['relay']=(args,[])
    return services


def stop(proc):
    if isinstance(proc,dict):
        for child in proc.values():
            stop(child)
    elif proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def start(c):
    children={}
    try:
        for name,(args,rows) in (settings(c) if c else {}).items():
            if rows:
                target=Path(args[-1])
                target.write_text('\n'.join(rows)+'\n')
                if name=='dhcp':
                    target.chmod(0o644)
                    isolate.directory(LEASES.parent,isolate.SERVER)
            uid={'dhcp':isolate.SERVER,'relay':isolate.RELAY}.get(name)
            p=children[name]=subprocess.Popen(args,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                            start_new_session=True,preexec_fn=(lambda:isolate.restrict(uid,(10,) if name=="relay" else isolate.NETWORK)) if uid else None)
            for _ in range(100):
                time.sleep(.05)
                if p.poll() is not None:
                    raise ValueError(name+' startup failed')
                if (uid and isolate.check(p.pid,uid)) or (not uid and re.search(r'^Uid:\s+65533\s+65533\s',Path('/proc',str(p.pid),'status').read_text(),re.M)):
                    break
            else:
                raise ValueError('DNS privilege check failed')
        time.sleep(.25)
        check(all(p.poll() is None for p in children.values()),'LAN service failed')
        return children
    except Exception:
        stop(children)
        raise


def status(proc,c):
    rows=[]
    if c and c.get('dhcp') and LEASES.exists():
        import struct
        data=isolate.read(LEASES,8+512*36)
        stamp=int.from_bytes(data[:8],'big')
        for i in range(8,len(data)-35,36):
            seconds,addr,mac=struct.unpack_from('!I4s6s',data,i)
            if stamp+seconds>time.time() and any(mac):
                rows.append(dict(mac=mac.hex(':'),address=str(ip.IPv4Address(addr)),expires=stamp+seconds))
        # Static leases are not in udhcpd's dynamic file. Show only observed neighbors separately.
    parts={k:'Running' if p.poll() is None else 'Stopped' for k,p in (proc or {}).items()}
    return dict(state='Disabled' if not parts else 'Stopped' if 'Stopped' in parts.values() else 'Running',
                components=parts,leases=rows)


def policy(c,rule):
    if not c.get('dns'):
        return
    a=ip.IPv4Interface(c['lanIP'])
    nic=c['lan']
    if c.get('dhcp'):
        rule('input',f'iifname "{nic}" udp sport 68 udp dport 67 counter accept')
        rule('output',f'oifname "{nic}" udp sport 67 udp dport 68 counter accept')
    for proto in ('udp','tcp'):
        rule('input',f'iifname "{nic}" ip saddr {a.network} ip daddr {a.ip} {proto} dport 53 counter accept')
        rule('output',f'oifname "{nic}" ip saddr {a.ip} ip daddr {a.network} {proto} sport 53 ct state established counter accept')
        for wan in [c['wan']]+[v['nic'] for v in c.get('backups',[])]:
            for server in c['dns']:
                rule('output',f'oifname "{wan}" ip daddr {server} {proto} dport 53 counter accept')
                rule('input',f'iifname "{wan}" ip saddr {server} {proto} sport 53 ct state established counter accept')
