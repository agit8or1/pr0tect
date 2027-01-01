"""Only for an isolated QEMU guest with veth, /var/run -> /run and iproute2 first."""
import builtins,contextlib,secrets,sys,subprocess as sp,time
from pathlib import Path
import router,tunnels,edge,socket,threading

def run(*cmd,**kw):
    return sp.run(cmd,check=True,**kw)

def ns(n,*args):
    return ['ip','netns','exec',n,*args]

def policy(c):
    run('nft','-f','-',input=router.policy(c,None),text=True)

def probe(c,remote,targets):
    for mode,direction in [('off',''),('log','ingress'),('block','ingress'),('log','egress'),('block','egress'),('off','')]:
        a=c['advanced']
        a.pop('ipBlock',None)
        if direction:
            a['ipBlock']=dict(mode=mode,ingress=[],egress=[])
            a['ipBlock'][direction]=[remote+'/32']
        policy(c)
        for addr in targets:
            rc=sp.call(['ping','-c','1','-W','2',addr])
            assert rc==(1 if mode=='block' else 0),(addr,mode,rc)
            print('PASS',addr,mode,direction,flush=True)
        if direction:
            chain='input' if direction=='ingress' else 'output'
            stats=sp.check_output(['nft','list','chain','inet','protect',chain],text=True)
            hits=[r for r in stats.splitlines() if '@rep_' in r]
            assert hits and all('counter packets 0 ' not in r for r in hits),hits

def lan_server():
    def serve(port):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            s.bind(('192.168.3.2',port));s.listen()
            while True:
                conn,_=s.accept()
                with conn:conn.sendall(b'pr0tect-allowed')
    for port in (8080,8081):
        threading.Thread(target=serve,args=(port,),daemon=True).start()
    Path('/tmp/server-ready').touch()
    while True:time.sleep(1)

def routed(c,pub):
    for zone,dev,src in [('OVPN','tun0','172.18.1.1'),('IPSEC','ipsec0','172.18.2.1'),('VPN','wg0','172.18.3.1')]:
        if zone=='VPN':
            run('wg','set','wg0','peer',pub,'allowed-ips','172.18.3.2/32,192.168.3.2/32')
        run('ip','route','replace','192.168.3.2/32','dev',dev,'src',src)
        policy(c)
        # The initiating host is a simulated VPN client; permit its local
        # test sockets. The receiving appliance keeps the generated policy.
        run('nft','add','rule','inet','protect','output','oifname',dev,'ip','saddr',src,'ip','daddr','192.168.3.2','tcp','dport','{','8080,','8081','}','counter','accept')
        run('nft','add','rule','inet','protect','input','iifname',dev,'ip','saddr','192.168.3.2','ip','daddr',src,'tcp','sport','{','8080,','8081','}','ct','state','established','counter','accept')
        with socket.socket() as sock:
            sock.settimeout(4);sock.bind((src,0));sock.connect(('192.168.3.2',8080))
            assert sock.recv(64)==b'pr0tect-allowed'
        print('ROUTED TCP PASS',zone,flush=True)
        with socket.socket() as sock:
            sock.settimeout(2);sock.bind((src,0))
            try:sock.connect(('192.168.3.2',8081))
            except TimeoutError:pass
            else:raise AssertionError('unapproved port reached LAN: '+zone)
        print('ROUTED TCP DENY PASS',zone,flush=True)

def peer(name):
    for directory in ['/boot','/run']:
        run('mount','-t','tmpfs','tmpfs',directory)
    builtins.input=lambda q:'1'
    tunnels.enroll(contextlib.nullcontext,None)
    Path('/tmp/'+name).write_text(tunnels.run('openssl','x509','-in',str(tunnels.CERT),'-noout','-fingerprint','-sha256').stdout.decode().strip().split('=')[1])
    left=name=='lan'
    other='wan' if left else 'lan'
    while not Path('/tmp/'+other).exists():time.sleep(.1)
    tunnels.PSK.write_text(Path('/tmp/shared').read_text())
    remote='10.2.0.2' if left else '10.1.0.2'
    suffix='1/30' if left else '2/30'
    c=dict(wanIP=('10.1.0.2' if left else '10.2.0.2')+'/24',wan='peer',gateway='10.1.0.1' if left else '10.2.0.1',
        lan='inside',lanIP='192.168.3.1/24',nat=True,rules=[],forwards=[],advanced=dict(
        openvpn=dict(address='172.18.1.'+suffix,endpoint=remote,role='client' if left else 'server',fingerprint=Path('/tmp/'+other).read_text()),
        ipsec=dict(address='172.18.2.'+suffix,endpoint=remote)))
    key=sp.check_output(['wg','genkey'])
    edge.KEY.write_bytes(key)
    Path('/tmp/'+name+'.pub').write_bytes(sp.check_output(['wg','pubkey'],input=key))
    while not Path('/tmp/'+other+'.pub').exists():time.sleep(.1)
    pub=Path('/tmp/'+other+'.pub').read_text().strip()
    c['advanced']['vpn']=dict(address='172.18.3.'+suffix,listen=51820,
        peers=[dict(public=pub,address='172.18.3.2' if left else '172.18.3.1')])
    tunnels.validate(c)
    if not left:
        Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
        c['rules']=[dict(zone=z,to='LAN',source=src+'/32',dest='192.168.3.2/32',proto='tcp',port=8080,action='accept',log=True)
                    for z,src in [('OVPN','172.18.1.1'),('IPSEC','172.18.2.1'),('VPN','172.18.3.1')]]
    policy(c)
    try:
        edge.configure(c,contextlib.nullcontext,router.links(c))
        if left:run('wg','set','wg0','peer',pub,'endpoint',remote+':51820')
        time.sleep(15)
        run('swanctl','--list-sas',stderr=sp.DEVNULL)
        if left:
            probe(c,remote,['172.18.1.2','172.18.2.2','172.18.3.2'])
            routed(c,pub)
            Path('/tmp/done').touch()
        else:
            for _ in range(120):
                if Path('/tmp/done').exists():break
                time.sleep(.5)
    finally:edge.cleanup(c)

def main():
    for i,n in enumerate(('lan','wan'),1):
        run('ip','netns','add',n)
        run('ip','link','add',n,'type','veth','peer','name','peer','netns',n)
        run('ip','addr','add',f'10.{i}.0.1/24','dev',n)
        run('ip','link','set',n,'up')
        for cmd in ('link set lo up','link set peer up',f'addr add 10.{i}.0.2/24 dev peer',f'route add default via 10.{i}.0.1'):
            run('ip','-n',n,*cmd.split())
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    run('ip','netns','add','target')
    run('ip','link','add','inside','type','veth','peer','name','target','netns','target')
    run('ip','link','set','inside','netns','wan')
    run('ip','-n','wan','addr','add','192.168.3.1/24','dev','inside')
    run('ip','-n','wan','link','set','inside','up')
    for cmd in ('link set lo up','link set target up','addr add 192.168.3.2/24 dev target','route add default via 192.168.3.1'):
        run('ip','-n','target',*cmd.split())
    server=sp.Popen(ns('target','python3.13','-u','/packet_lab.py','server'))
    for _ in range(50):
        if Path('/tmp/server-ready').exists():break
        time.sleep(.1)
    else:raise RuntimeError('LAN listener not ready')
    Path('/tmp/shared').write_text(secrets.token_hex(32))
    procs=[sp.Popen(ns(n,'python3.13','-u','/packet_lab.py',n)) for n in ('lan','wan')]
    for p in procs:
        if p.wait(110):raise RuntimeError('Peer test failed')
    server.terminate()
    print('LAB PASSED')

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='server':lan_server()
    elif len(sys.argv)>1:peer(sys.argv[1])
    else:main()
