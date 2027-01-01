"""Restricted QEMU user-mode DHCP diagnostic, isolated, no host egress."""
from pathlib import Path
import router,edge,lan
assert Path('/lab-only').is_file()
c={'wan':'eth0','advanced':{'dhcpWAN':True}}
router.nft(None,None,bootstrap=c)
try:
    client,result=edge.acquire(c)
except edge.WanLeaseUnavailable as err:
    print('Restricted slirp: no valid lease:',err,flush=True)
else:
    print('Restricted slirp lease:',result,flush=True)
    lan.stop(client)
