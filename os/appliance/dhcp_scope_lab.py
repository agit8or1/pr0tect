"""Positive DHCP regression in isolated disposable VM."""
import ipaddress,contextlib,subprocess as sp,time
from pathlib import Path
import router,edge,lan,lease
def run(*args):return sp.run(args,check=True,timeout=10)
assert Path('/lab-only').is_file()
run('ip','netns','add','isp')
run('ip','link','add','wan0','type','veth','peer','name','provider','netns','isp')
run('ip','-n','isp','link','set','lo','up')
run('ip','-n','isp','addr','add','10.20.2.1/24','dev','provider')
run('ip','-n','isp','link','set','provider','up')
c={'wan':'wan0','advanced':{'dhcpWAN':True}}
config=Path('/tmp/isp.conf')
config.write_text('start 10.20.2.15\nend 10.20.2.30\ninterface provider\nopt subnet 255.255.255.0\nopt router 10.20.2.1\nopt lease 3600\nlease_file /tmp/isp.leases\npidfile /tmp/isp.pid\n')
Path('/tmp/isp.leases').touch()
p=sp.Popen(['ip','netns','exec','isp','udhcpd','-f',str(config)],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
try:
    time.sleep(1)
    assert p.poll() is None
    router.nft(None,None,bootstrap=c)
    client,result=edge.acquire(c)
    try:
        assert ipaddress.IPv4Address('10.20.2.15')<=ipaddress.IPv4Interface(result['wanIP']).ip<=ipaddress.IPv4Address('10.20.2.30') and result['gateway']=='10.20.2.1',result
        assert lease.current(__import__('json').loads(edge.LEASE.read_text()),result['wanIP'],result['gateway'],time.monotonic())
        print('PASS real WAN DHCP discover/offer/request/ack with valid gateway and bounded lease',flush=True)
    finally:lan.stop(client)
finally:
    p.terminate();p.wait(timeout=10)
print('PASS exact Build 32 WAN DHCP client against isolated upstream',flush=True)
