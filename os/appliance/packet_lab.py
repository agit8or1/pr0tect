"""Only for an isolated QEMU guest with veth, /var/run -> /run and iproute2 first."""
import builtins,contextlib,secrets,sys,subprocess as sp,time
from pathlib import Path
import router,tunnels,edge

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
    policy(c)
    try:
        edge.configure(c,contextlib.nullcontext,router.links(c))
        if left:run('wg','set','wg0','peer',pub,'endpoint',remote+':51820')
        time.sleep(15)
        run('swanctl','--list-sas',stderr=sp.DEVNULL)
        if left:
            probe(c,remote,['172.18.1.2','172.18.2.2','172.18.3.2'])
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
    Path('/tmp/shared').write_text(secrets.token_hex(32))
    procs=[sp.Popen(ns(n,'python3.13','-u','/packet_lab.py',n)) for n in ('lan','wan')]
    for p in procs:
        if p.wait(110):raise RuntimeError('Peer test failed')
    print('LAB PASSED')

if __name__=='__main__':
    if len(sys.argv)>1:peer(sys.argv[1])
    else:main()
