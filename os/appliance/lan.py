"""Validated LAN-only DNS and DHCP service, managed by the appliance supervisor."""
import ipaddress as ip
from pathlib import Path
import re
import subprocess
import time

LEASES=Path('/run/lan.leases')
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


def arguments(c):
    validate(c)
    a=ip.IPv4Interface(c['lanIP'])
    args=['/usr/bin/dnsmasq','--keep-in-foreground','--conf-file=/dev/null','--no-hosts','--no-resolv',
          '--no-poll','--user=lan','--group=lan','--bind-interfaces','--except-interface=lo',
          '--interface='+c['lan'],'--pid-file='+str(PID),'--log-facility=-','--cache-size=512',
          '--domain-needed','--stop-dns-rebind','--bogus-priv','--local=/home.arpa/','--host-record=gateway.home.arpa,'+str(a.ip)]
    for r in c.get('advanced',{}).get('records',[]):
        args+=['--host-record='+r['name']+','+r['address'],'--local=/'+r['name']+'/']
    for v in c.get('advanced',{}).get('vlans',[]):
        if v['relay']:
            args+=['--interface='+c['lan']+'.'+str(v['tag']),
                   '--dhcp-relay='+str(ip.IPv4Interface(v['address']).ip)+','+v['relay']+','+c['lan']]
    if not c.get('dns'):
        args.append('--port=0')
    args+=['--server='+v for v in c.get('dns',[])]
    if 'dhcp' in c:
        d=c['dhcp']
        args+=['--dhcp-leasefile='+str(LEASES),'--dhcp-lease-max=576','--dhcp-ignore-names',
               '--dhcp-range='+','.join([d['start'],d['end'],str(a.netmask),str(d['minutes'])+'m']),
               '--dhcp-option=3,'+str(a.ip),'--dhcp-option=6,'+str(a.ip)]
        args+=['--dhcp-host='+r['mac']+','+r['address'] for r in d['reservations']]
    return args


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def start(c):
    if not c or not (c.get('dns') or any(v['relay'] for v in c.get('advanced',{}).get('vlans',[]))):
        return None
    PID.unlink(missing_ok=True)
    proc=subprocess.Popen(arguments(c),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                break
            if PID.exists() and PID.read_text().strip()==str(proc.pid):
                status=Path('/proc',str(proc.pid),'status').read_text()
                if re.search(r'^Uid:\s+65533\s+65533\s',status,re.M):
                    return proc
            time.sleep(.05)
        raise ValueError('LAN service startup failed. Check DNS and DHCP settings.')
    except Exception:
        stop(proc)
        raise


def status(proc,c):
    if not c or not (c.get('dns') or any(v['relay'] for v in c.get('advanced',{}).get('vlans',[]))):
        return dict(state='Disabled',leases=[])
    rows=[]
    if c.get('dhcp') and LEASES.exists():
        with LEASES.open('rb') as f:
            for line in f.read(131072).decode('ascii','replace').splitlines():
                fields=line.split()
                if len(fields)>=3 and fields[0].isdigit() and len(fields[0])<=12 and int(fields[0])>time.time():
                    rows.append(dict(mac=fields[1],address=fields[2],expires=int(fields[0])))
    return dict(state='Running' if proc and proc.poll() is None else 'Stopped',leases=rows[:576])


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
