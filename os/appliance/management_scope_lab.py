"""Packet-level private management scope regression for a disposable isolated VM."""
import ipaddress as ip,json,os,socket,subprocess as sp,sys,threading,time
from pathlib import Path
import router
def cmd(*args):return sp.run(args,check=True,timeout=10)
def client(src):
    try:
        with socket.socket() as s:
            s.settimeout(1.2);s.bind((src,0));s.connect(('192.168.45.1',8443));s.sendall(src.encode())
            if s.recv(100)==src.encode():return 0
    except OSError:return 2
    return 3
def main():
    assert Path('/lab-only').is_file(), 'Run only inside disposable VM'
    assert Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='0'
    c=ip.IPv4Interface('192.168.45.1/24')
    sources=list(map(str,router.private_management_sources(c)))
    gate,remote=router.management_route(c,'192.168.45.2',sources)
    assert len(remote)>8 and tuple(router.mgmt_sources(('mgmt0',c,remote)))==router.MANAGEMENT_PRIVATE
    cmd('ip','netns','add','client')
    cmd('ip','link','add','mgmt0','type','veth','peer','name','endpoint','netns','client')
    cmd('ip','addr','add',str(c),'dev','mgmt0')
    cmd('ip','link','set','mgmt0','up')
    for args in [('link','set','lo','up'),('link','set','endpoint','up'),('addr','add','192.168.45.2/24','dev','endpoint')]:cmd('ip','-n','client',*args)
    clients=['192.168.45.2','10.41.5.5','172.20.50.4','100.64.8.9','192.168.22.50','203.0.113.9']
    for src in clients[1:]:cmd('ip','-n','client','addr','add',src+'/32','dev','lo')
    for n in remote:cmd('ip','route','add',str(n),'via',str(gate),'dev','mgmt0')
    # A test-only route ensures the public source is routable; nft must deny it.
    cmd('ip','route','add','203.0.113.9/32','via',str(gate),'dev','mgmt0')
    assert not sp.check_output(['ip','route','show','default'],text=True).strip()
    receipts=[]
    listener=socket.socket();listener.bind((str(c.ip),8443));listener.listen(10)
    def serve():
        while True:
            s,peer=listener.accept()
            with s:
                s.settimeout(2);data=s.recv(100)
                if data:receipts.append(peer[0]);s.sendall(data)
    threading.Thread(target=serve,daemon=True).start()
    def probe(src,allowed):
        old=len(receipts)
        status=sp.run(['ip','netns','exec','client','python3.13','/management_scope_lab.py','client',src],timeout=5).returncode
        assert (status==0)==allowed,(src,status)
        assert receipts[old:]==([src] if allowed else []),(src,receipts)
        print('PASS TCP',src,'allowed' if allowed else 'denied',flush=True)
    def ping(src,allowed):
        status=sp.run(['ip','netns','exec','client','ping','-I',src,'-c','1','-W','1',str(c.ip)],capture_output=True,timeout=4).returncode
        assert (status==0)==allowed,(src,status)
        print('PASS ping',src,'allowed' if allowed else 'denied',flush=True)
    router.nft(None,('mgmt0',c,remote),check=True)
    router.nft(None,('mgmt0',c,remote))
    for src in clients:probe(src,src!=clients[-1]);ping(src,src!=clients[-1])
    # Legacy profile restricted to one off-link source must stay restricted.
    _,narrow=router.management_route(c,str(gate),['10.41.5.5/32'])
    router.nft(None,('mgmt0',c,narrow))
    probe(clients[0],True);probe(clients[1],True);probe(clients[2],False)
    # WAN recovery must still require precisely one host and no diagnostic ping.
    wan=(ip.IPv4Network('10.41.5.5/32'),)
    router.nft(None,('mgmt0',c,wan,'wan'))
    probe(clients[1],True);probe(clients[0],False);ping(clients[1],False)
    router.nft(None,None)
    probe(clients[0],False);probe(clients[1],False)
    assert not sp.check_output(['ip','route','show','default'],text=True).strip()
    print('PASS management scope, legacy restriction, WAN /32 guard, closed session and no default route',flush=True)
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='client':sys.exit(client(sys.argv[2]))
    main()
