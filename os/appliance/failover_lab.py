"""Isolated QEMU first-hop failover test, never run on real gateways.

Two independent simulated WAN endpoints share a test destination IP; listener
receipts and NAT source identify which WAN actually carried each new request.
"""
from pathlib import Path
import contextlib
import json
import subprocess as sp
import sys
import time

import edge
import router
import uplink
import firewall_lab as f

TARGET='198.18.0.1'
LAN='192.168.3.2'


def main():
    assert Path('/lab-only').is_file()
    f.ROOT.mkdir()
    for name,dev,host in [('lan','inside',LAN),('primary','wan1','10.2.0.2'),('backup','wan2','10.3.0.2')]:
        f.cmd('ip','netns','add',name)
        f.cmd('ip','link','add',dev,'type','veth','peer','name','endpoint','netns',name)
        for args in [('link','set','lo','up'),('link','set','endpoint','up'),
                     ('addr','add',host+'/24','dev','endpoint')]:
            f.cmd('ip','-n',name,*args)
        if name=='lan':
            f.cmd('ip','-n',name,'route','add','default','via','192.168.3.1')
        else:
            f.cmd('ip','-n',name,'addr','add',TARGET+'/32','dev','lo')
    nics={i:Path('/sys/class/net',i,'address').read_text().strip() for i in ('inside','wan1','wan2')}
    c=dict(wan='wan1',lan='inside',wanIP='10.2.0.1/24',lanIP='192.168.3.1/24',gateway='10.2.0.2',
           nat=True,macs=nics,backups=[dict(nic='wan2',address='10.3.0.1/24',gateway='10.3.0.2')],
           forwards=[],rules=[dict(zone='LAN',to='WAN',proto='tcp',source=LAN+'/32',dest=TARGET+'/32',
                                   port=8100,action='accept',log=True)],advanced={})
    router.validate(c,nics)
    router.routes(c,True,None)
    edge.configure(c,contextlib.nullcontext,router.links(c))
    router.nft(c,None,check=True)
    router.nft(c,None)
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    procs=[sp.Popen(f.ns(name,'python3.13','-u','/firewall_lab.py','server',name,TARGET))
           for name in ('primary','backup')]
    monitor=sp.Popen(['python3.13','-u','/uplink.py',json.dumps([['wan1','10.2.0.2'],['wan2','10.3.0.2']]),'null','{}'])
    try:
        for _ in range(50):
            if all((f.ROOT/(n+'.ready')).exists() for n in ('primary','backup')):
                break
            time.sleep(.1)
        else:
            raise AssertionError('WAN endpoints not ready')

        def wait_active(expected):
            deadline=time.monotonic()+45
            while time.monotonic()<deadline:
                assert monitor.poll() is None,'Monitor exited'
                if uplink.REPORT.exists():
                    report=json.loads(uplink.REPORT.read_text())
                    if report['active']==expected and (expected is None or report['samples'][expected]>=2):
                        default=sp.check_output(['ip','route','show','default'],text=True)
                        assert (not default.strip() if expected is None else
                                ('dev wan'+str(expected+1)) in default), (report,default)
                        return
                time.sleep(.5)
            raise AssertionError(('Failover deadline',expected,uplink.REPORT.read_text()))

        serial=0
        def flow(name,expected):
            nonlocal serial
            serial+=1
            token='failover-'+str(serial)
            result=sp.run(f.ns('lan','python3.13','-u','/firewall_lab.py','client','tcp',TARGET,'8100','',token),
                          timeout=5,capture_output=True,text=True)
            hits={}
            for receiver in ('primary','backup'):
                file=f.ROOT/receiver
                hits[receiver]=[line for line in file.read_text().splitlines() if line.endswith(' '+token)] if file.exists() else []
            if expected is None:
                assert result.returncode!=0 and not any(hits.values()), (result,hits)
                assert not sp.check_output(['ip','route','show','default'],text=True).strip()
            else:
                receiver=('primary','backup')[expected]
                source=('10.2.0.1','10.3.0.1')[expected]
                assert result.returncode==0 and result.stdout.strip()==source+'|'+token, (result,hits)
                assert hits[receiver]==[f'tcp 8100 {source} {token}'] and not hits[('backup','primary')[expected]],hits
            print('PASS',name,flush=True)

        wait_active(0);flow('preferred WAN carries new flow',0)
        f.cmd('ip','-n','primary','link','set','endpoint','down')
        wait_active(1);flow('primary link loss moves new flow to backup',1)
        f.cmd('ip','-n','backup','link','set','endpoint','down')
        wait_active(None);flow('both links down removes default route and sends nothing',None)
        f.cmd('ip','-n','backup','link','set','endpoint','up')
        wait_active(1);flow('backup restoration restores new flow',1)
        f.cmd('ip','-n','primary','link','set','endpoint','up')
        wait_active(0);flow('preferred WAN recovers after hysteresis',0)
        print('FAILOVER LAB PASSED',flush=True)
    finally:
        monitor.terminate();monitor.wait(5)
        for p in procs:
            p.terminate();p.wait(5)
        edge.cleanup(c)


if __name__=='__main__':
    main()
