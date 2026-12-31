"""Isolated VM-only acceptance test for Build 31 IPv4 filter/NAT.

Uses two disconnected network namespaces with independent listeners. Never run
on an appliance or host network. Requires the VM's /lab-only marker, veth,
iproute2 and /var/run -> /run, and deliberately enables forwarding only here.
"""
import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import router
import sensor
import lan

WAN = '10.2.0.2'
LAN = '192.168.3.2'
WAN_GATE = '10.2.0.1'
LAN_GATE = '192.168.3.1'
PORTS = (8100, 8101, 8102, 8103)
ROOT = Path('/tmp/firewall-lab')


def cmd(*args, **kw):
    return subprocess.run(args, check=True, timeout=15, **kw)


def ns(name, *args):
    return ['ip', 'netns', 'exec', name, *args]


def serve(name, address):
    receipt = ROOT / name
    lock = threading.Lock()
    listeners = []
    for port in PORTS:
        for mode in ('tcp', 'udp'):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if mode == 'tcp' else socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((address, port))
            if mode == 'tcp':
                s.listen(32)
            listeners.append((s, mode, port))

    def handler(s, mode, port):
        while True:
            if mode == 'tcp':
                conn, peer = s.accept()
                with conn:
                    conn.settimeout(4)
                    try:
                        data = conn.recv(128)
                        if data:
                            reply = peer[0].encode() + b'|' + data
                            with lock:
                                with receipt.open('a') as f:
                                    f.write(f'{mode} {port} {peer[0]} {data.decode()}\n')
                            conn.sendall(reply)
                    except (TimeoutError, ConnectionError):
                        pass
            else:
                data, peer = s.recvfrom(128)
                with lock:
                    with receipt.open('a') as f:
                        f.write(f'{mode} {port} {peer[0]} {data.decode()}\n')
                s.sendto(peer[0].encode() + b'|' + data, peer)

    for s, mode, port in listeners:
        threading.Thread(target=handler, args=(s, mode, port), daemon=True).start()
    (ROOT / (name + '.ready')).touch()
    while True:
        time.sleep(1)


def client(mode, address, port, source, token):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if mode == 'tcp' else socket.SOCK_DGRAM) as s:
            s.settimeout(1.5)
            if source:
                s.bind((source, 0))
            s.connect((address, int(port)))
            s.sendall(token.encode())
            data = s.recv(256)
            if not data:
                return 3
            print(data.decode())
            return 0
    except (TimeoutError, ConnectionRefusedError, ConnectionResetError):
        return 2


def main():
    assert Path('/lab-only').is_file(), 'Disposable VM only'
    ROOT.mkdir()
    for name, device, g, h in [('lan', 'inside', LAN_GATE, LAN), ('wan', 'outside', WAN_GATE, WAN)]:
        cmd('ip', 'netns', 'add', name)
        cmd('ip', 'link', 'add', device, 'type', 'veth', 'peer', 'name', 'endpoint', 'netns', name)
        cmd('ip', 'addr', 'add', g + '/24', 'dev', device)
        cmd('ip', 'link', 'set', device, 'up')
        for args in [('link', 'set', 'lo', 'up'), ('link', 'set', 'endpoint', 'up'),
                     ('addr', 'add', h + '/24', 'dev', 'endpoint'),
                     ('route', 'add', 'default', 'via', g)]:
            cmd('ip', '-n', name, *args)
    cmd('ip','-n','wan','addr','add','10.2.0.3/24','dev','endpoint')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    procs = [subprocess.Popen(ns(name, 'python3.13', '-u', '/packet_lab.py', 'server', name, addr))
             for name, addr in [('lan', LAN), ('wan', WAN)]]
    try:
        for _ in range(50):
            if all((ROOT / (name + '.ready')).exists() for name in ('lan', 'wan')):
                break
            time.sleep(.1)
        else:
            raise AssertionError('Independent listeners did not start')
        nics = {x: Path('/sys/class/net', x, 'address').read_text().strip() for x in ('inside','outside')}
        c = dict(wan='outside', lan='inside', wanIP=WAN_GATE+'/24', lanIP=LAN_GATE+'/24',
                 gateway=WAN, nat=True, macs=nics, rules=[], forwards=[], advanced={})
        def policy(config, offline=False):
            router.validate(config, nics)
            router.nft(config, None, check=True, offline=offline)
            router.nft(config, None, offline=offline)

        tests = 0
        def probe(name, sender, mode, addr, port, allowed, expected=None, source='', service_port=None,
                  receiver=None):
            nonlocal tests
            target = receiver or ('wan' if sender == 'lan' else 'lan')
            token = 'case-' + str(tests)
            tests += 1
            result = subprocess.run(ns(sender, 'python3.13','-u','/packet_lab.py','client',
                                       mode, addr, str(port), source, token),
                                    text=True, capture_output=True, timeout=5)
            log = ROOT / target
            hits = [line for line in log.read_text().splitlines() if line.endswith(' '+token)] if log.exists() else []
            if allowed:
                assert result.returncode == 0 and result.stdout.strip() == expected+'|'+token, (name,result)
                assert hits == [f'{mode} {service_port or port} {expected} {token}'], (name,hits)
            else:
                assert result.returncode == 2 and not hits, (name,result,hits)
            print('PASS', name, flush=True)

        policy(c)
        probe('default deny TCP', 'lan','tcp',WAN,8100,False)
        probe('default deny UDP', 'lan','udp',WAN,8100,False)
        probe('unsolicited WAN to LAN denied', 'wan','tcp',LAN,8100,False)
        base = copy.deepcopy(c)
        for mode in ('tcp','udp'):
            c['rules'].append(dict(zone='LAN',to='WAN',proto=mode,source='192.168.3.0/24',
                dest='10.2.0.2/32',port=8100,action='accept',log=True))
        c['rules'].insert(0, dict(c['rules'][0],port=8101,action='drop'))
        c['rules'].append(dict(c['rules'][1],port=8101))
        for mode in ('tcp','udp'):
            c['forwards'].append(dict(proto=mode,source=WAN+'/32',external=9100,host=LAN,internal=8102))
        policy(c)
        probe('TCP permitted, SNAT and reply', 'lan','tcp',WAN,8100,True,WAN_GATE)
        probe('UDP permitted, SNAT and reply', 'lan','udp',WAN,8100,True,WAN_GATE)
        probe('ordered drop wins', 'lan','tcp',WAN,8101,False)
        probe('unlisted port denied', 'lan','tcp',WAN,8103,False)
        probe('TCP source-scoped DNAT', 'wan','tcp',WAN_GATE,9100,True,WAN,source=WAN,service_port=8102)
        probe('UDP source-scoped DNAT', 'wan','udp',WAN_GATE,9100,True,WAN,source=WAN,service_port=8102)
        probe('untrusted source cannot DNAT', 'wan','tcp',WAN_GATE,9100,False,source='10.2.0.3')
        probe('untrusted source cannot UDP DNAT', 'wan','udp',WAN_GATE,9100,False,source='10.2.0.3')
        probe('direct inbound bypass denied', 'wan','tcp',LAN,8102,False)
        for direction in ('ingress', 'egress'):
            for mode in ('log','block'):
                c['advanced']['ipBlock']=dict(mode=mode, ingress=[], egress=[])
                c['advanced']['ipBlock'][direction]=[WAN+'/32']
                policy(c)
                probe(direction+' '+mode+' forward', 'wan' if direction=='ingress' else 'lan',
                      'tcp', WAN_GATE if direction=='ingress' else WAN,
                      9100 if direction=='ingress' else 8100, mode=='log',
                      WAN if direction=='ingress' else WAN_GATE,
                      source=WAN if direction=='ingress' else '',service_port=8102 if direction=='ingress' else None)
                if mode=='block':
                    rules = subprocess.check_output(['nft','list','chain','inet','protect','forward'],text=True)
                    match = [line for line in rules.splitlines() if '@rep_'+direction in line and ' drop' in line]
                    assert match and any('counter packets 0 ' not in line for line in match), match
        del c['advanced']['ipBlock']
        policy(c)
        probe('allow after blacklist removal', 'lan','tcp',WAN,8100,True,WAN_GATE)
        c['nat']=False
        policy(c)
        probe('no NAT preserves source', 'lan','tcp',WAN,8100,True,LAN)
        c['nat']=True
        if '--inspection' in sys.argv:
            inspect = copy.deepcopy(c)
            inspect['forwards']=[
                dict(proto='tcp',source='10.2.0.0/24',external=9100,host=LAN,internal=8102),
                dict(proto='tcp',source='10.2.0.0/24',external=9101,host=LAN,internal=8103)]
            inspect['advanced']['inspect']={
                'assets':[dict(host=LAN,product='lab-service')],
                'catalog':[dict(id='lab-template',product='lab-service',port=8102,severity=7,exposed=True,exploited=False)],
                'training':[dict(severity=7,exposed=True,exploited=False,recommend=True) for _ in range(3)],
                'approved':['lab-template'],'protocols':[]}
            policy(inspect)
            ids=sensor.start(inspect)
            try:
                assert sensor.report(inspect,ids)['state']=='Running'
                probe('IDS benign alternate service','wan','tcp',WAN_GATE,9101,True,WAN,source=WAN,service_port=8103)
                assert not sensor.report(inspect,ids)['guards']
                probe('passive IDS service connection','wan','tcp',WAN_GATE,9100,True,WAN,source=WAN,service_port=8102)
                for _ in range(50):
                    candidates=sensor.report(inspect,ids)['guards']
                    if candidates:
                        break
                    time.sleep(.2)
                else:
                    raise AssertionError('No real IDS proposal')
                proposal=next(p for p in candidates if p['source']==WAN and p['destination']==LAN and p['port']==8102)
                print('PASS actual passive Suricata alert and scoped guard proposal',flush=True)
                try:
                    sensor.guard(inspect,ids,dict(proposal,source='10.2.0.3'))
                except ValueError:
                    print('PASS changed proposal rejected',flush=True)
                else:
                    raise AssertionError('Unobserved source guard accepted')
                sensor.guard(inspect,ids,proposal)
                probe('approved temporary guard blocks matched flow','wan','tcp',WAN_GATE,9100,False,source=WAN)
                probe('approved guard leaves alternate port','wan','tcp',WAN_GATE,9101,True,WAN,source=WAN,service_port=8103)
                probe('approved guard leaves different source','wan','tcp',WAN_GATE,9100,True,'10.2.0.3',source='10.2.0.3',service_port=8102)
                cmd('nft','flush','set','inet','protect','guarded')
                probe('clearing guard restores connection','wan','tcp',WAN_GATE,9100,True,WAN,source=WAN,service_port=8102)
                print('INSPECTION LAB PASSED',flush=True)
            finally:
                lan.stop(ids)
        policy(c,offline=True)
        probe('offline mode fail closed', 'lan','tcp',WAN,8100,False)
        policy(c)
        for i in range(30):
            probe('bounded repeated flow '+str(i+1),'lan','tcp' if i%2==0 else 'udp',WAN,8100,True,WAN_GATE)
        policy(base)
        probe('replaced policy denies new flow','lan','tcp',WAN,8100,False)
        print('FIREWALL LAB PASSED', tests,flush=True)
    finally:
        for p in procs:
            p.terminate()
            p.wait(5)


if __name__ == '__main__':
    if len(sys.argv)>1 and sys.argv[1]=='server':
        serve(*sys.argv[2:])
    elif len(sys.argv)>1 and sys.argv[1]=='client':
        sys.exit(client(*sys.argv[2:]))
    else:
        main()
