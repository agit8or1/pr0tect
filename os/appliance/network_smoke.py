"""Manual isolated end-to-end VM acceptance. Uses no physical devices or external network."""
from pathlib import Path
import pexpect, socket, json, ssl, http.client, time, re, os, tempfile, secrets, hashlib, base64, shutil, struct
from dhcp_fixture import start
DIST=Path(__file__).resolve().parents[1]/'dist'
iso=DIST/'pr0tect-os-27.iso'
temp=tempfile.TemporaryDirectory()
disk=Path(temp.name)/'test.raw'
lan_capture=Path(temp.name)/'lan.pcap'
seed=os.environ.get('LAB_VERIFIED_DISK')
if seed:
    # Read-only input: clone the independently verified generated fixture.
    p=Path(seed)
    with p.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==os.environ['LAB_VERIFIED_DISK_SHA256']
    with p.open('rb') as src,disk.open('wb') as dst:
        while block:=src.read(1024*1024):
            if not any(block):dst.seek(len(block),1)
            else:dst.write(block)
        dst.truncate(p.stat().st_size)
else:
    with disk.open('wb') as f:f.truncate(3*1024**3)
Q=os.environ.get('QEMU','qemu-system-x86_64')
port=int(os.environ.get('LAB_PORT_BASE','19450'))
firmware=os.environ.get('LAB_FIRMWARE','bios')
if firmware not in ('bios','uefi'):raise ValueError('LAB_FIRMWARE must be bios or uefi')
opts=['-machine','pc,accel=tcg' if firmware=='bios' else 'q35,accel=tcg','-cpu',os.environ.get('LAB_CPU','max'),'-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none',
      '-drive',f'if=virtio,format=raw,file={disk}','-netdev',f'socket,id=wan,udp=127.0.0.1:{port-5},localaddr=127.0.0.1:{port-4}',
      '-device','virtio-net-pci,netdev=wan,romfile=,mac=52:54:00:00:25:01',
      '-netdev',f'user,id=lan,restrict=on,net=192.168.10.0/24,host=192.168.10.2,hostfwd=tcp:127.0.0.1:{port+3}-192.168.10.1:8443,hostfwd=udp:127.0.0.1:{port+4}-192.168.10.1:53',
      '-device','virtio-net-pci,netdev=lan,romfile=,mac=52:54:00:00:25:02',
      '-object',f'filter-dump,id=lan_capture,netdev=lan,file={lan_capture}','-device','virtio-serial-pci',
      '-chardev',f'socket,id=qga,host=127.0.0.1,port={port+2},server=on,wait=off',
      '-device','virtserialport,chardev=qga,name=org.qemu.guest_agent.0','-no-reboot']
if os.environ.get('QEMU_DATA'):opts+=['-L',os.environ['QEMU_DATA']]
if firmware=='uefi':opts+=['-drive','if=pflash,format=raw,readonly=on,file='+os.environ.get('OVMF','/usr/share/OVMF/OVMF_CODE_4M.fd')]
def boot(install,uefi=False):
 options=list(opts)
 if install:options[options.index('-m')+1]='3072'
 if uefi:
  options[options.index('-machine')+1]='q35,accel=tcg'
  options+=['-drive','if=pflash,format=raw,readonly=on,file='+os.environ['OVMF']]
 v=pexpect.spawn(Q,options+(['-cdrom',str(iso),'-boot','d'] if install else []),timeout=420,encoding='utf-8')
 v.expect_exact('serial 115200',timeout=180);v.send('\x1b[B\r');return v
def rpc(name):
 with socket.create_connection(('127.0.0.1',port+2),10) as s:
  s.settimeout(10);f=s.makefile('rwb');f.write(b'\xff'+json.dumps({'execute':'guest-sync-delimited','arguments':{'id':25}}).encode()+b'\n');f.flush();assert json.loads(f.readline().lstrip(b'\xff'))['return']==25
  f.write(json.dumps({'execute':name}).encode()+b'\n');f.flush();return json.loads(f.readline())
def say(t): print(t,flush=True)
def lan_dns_response(payload):
 # SLIRP UDP hostfwd may fail to relay a reply even when the guest emitted
 # a valid wire packet. Verify both the request and the response on the
 # isolated LAN Ethernet capture, rather than treating counters as proof.
 raw=lan_capture.read_bytes()
 assert raw[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4'), 'Unexpected pcap format'
 endian='<' if raw[:4]==b'\xd4\xc3\xb2\xa1' else '>'
 offset=24; requests=set();responses=set()
 while offset+16<=len(raw):
  _,_,n,_=struct.unpack_from(endian+'IIII',raw,offset);offset+=16
  f=raw[offset:offset+n];offset+=n
  if len(f)<42 or f[12:14]!=b'\x08\x00' or f[23]!=17:continue
  p=14+(f[14]&15)*4
  if len(f)<p+20:continue
  source,dest,length,_=struct.unpack_from('!HHHH',f,p)
  data=f[p+8:p+length]
  if data[:2]!=payload[:2] or len(data)<12:continue
  if dest==53 and data==payload and f[30:34]==socket.inet_aton('192.168.10.1'):
   requests.add((f[26:30],source))
  if source==53 and data[2]&128 and data[3]&15==3 and f[26:30]==socket.inet_aton('192.168.10.1'):
   responses.add((f[30:34],dest))
 return bool(requests & responses)
word=secrets.token_urlsafe(24)
def login(v,first=False):
 def ans(prompt,value):
  v.expect_exact(prompt);v.sendline(value)
 if first:
  ans('New password: ',word);ans('Confirm password: ',word)
 ans('pr0tect login: ','admin');ans('Password: ',word)
 v.expect_exact('Select option: ')
 rows=re.findall(r'^\s*(\d+)\s+(?:Log out|Interface status|Routing table|Start private|Power off|Firewall rules|Disable routing|Change owner|Restart|Configure interfaces|Enroll admin|Start read-only|Promote staged|Add named|Retry WAN)',v.before,re.M)
 # ANSI prefix can hide labels only outside the numbered menu lines.
 assert rows==[str(i) for i in range(15)],rows
 return ans
def qga_addresses():
 return str(rpc('guest-network-get-interfaces'))
if __name__=='__main__':
    if not seed:
     with boot(True) as v:
      v.expect_exact('Legacy BIOS' if firmware=='bios' else 'UEFI');v.expect_exact('Proceed with installation? [y/N]: ')
      say('Build 27 '+firmware+' installer reached safe consent')
      v.sendline('y');v.expect_exact('Installation verified',timeout=420);say('Build 27 '+firmware+' actual installation/readback passed');v.sendline('');v.expect(pexpect.EOF)
    else:say('Using byte-verified cloned installer disk fixture')
    with boot(False) as v:
     v.expect_exact('build 27 | slot A | stable A',timeout=180)
     ans=login(v,True);say(f'{firmware} installed disk, enrollment, login, sorted menu 0–14')
     assert rpc('guest-ping')=={'return':{}}
     assert rpc('guest-exec')['error']['class']=='CommandNotFound'
     v.sendline('9')
     ans('WAN / upstream adapter','1');ans('LAN / private adapter','1')
     v.expect_exact('IDs do not change between WAN and LAN.')
     ans('LAN / private adapter','2')
     ans('WAN mode [1]: ','1');ans('LAN IPv4 address or CIDR: ','192.168.10.1')
     ans('Subnet mask or prefix','255.255.255.0')
     ans('Enable private LAN DHCP server?','n');ans('Apply this configuration','y')
     v.expect_exact('WAN DHCP unavailable.',timeout=100)
     v.expect_exact('Keep this configuration',timeout=90);v.sendline('y')
     ans('Press Enter to return to the menu: ','');v.expect_exact('Select option: ')
     addresses=qga_addresses();assert '192.168.10.1' in addresses and '192.0.2.15' not in addresses and '192.0.2.2' not in addresses,addresses
     assert 'Awaiting DHCP lease' in v.before and 'Forwarding OFF' in v.before,v.before
     say('No ISP lease: selected LAN has actual static IP, WAN has no fake address; forwarding off')
     start(port-5,port-4);v.sendline('14');ans('Retry the WAN DHCP lease now','y')
     v.expect_exact('WAN lease acquired.',timeout=100)
     ans('Press Enter to return to the menu: ','');v.expect_exact('Select option: ')
     addresses=qga_addresses();assert '192.0.2.15' in addresses and '192.168.10.1' in addresses,addresses
     say('WAN retry issued real DHCP DISCOVER/REQUEST, obtained actual IPv4 on eth0')
     v.sendline('9');ans('WAN / upstream adapter','52:54:00:00:25:01');ans('LAN / private adapter','52:54:00:00:25:02')
     ans('WAN mode [1]: ','2');ans('WAN IPv4 address or CIDR: ','192.0.2.20/24');ans('WAN gateway: ','192.0.2.1')
     ans('LAN IPv4 address or CIDR: ','192.168.10.1/24');ans('Enable private LAN DHCP server?','n')
     ans('Apply this configuration','y');ans('Keep this configuration','y')
     ans('Press Enter to return to the menu: ','');v.expect_exact('Select option: ')
     addresses=qga_addresses();assert '192.0.2.20' in addresses and '192.168.10.1' in addresses,addresses
     say('MAC-based re-selection; actual static WAN and LAN changed and committed')
     v.sendline('4');ans('Press Enter','');v.expect(pexpect.EOF)
    with boot(False) as v:
     v.expect_exact('build 27 | slot A | stable A',timeout=180);ans=login(v)
     addresses=qga_addresses();assert '192.0.2.20' in addresses and '192.168.10.1' in addresses,addresses
     assert '192.0.2.1' in v.before,v.before
     say('Reboot retained static WAN, gateway and LAN')
     v.sendline('3');ans('Management NIC on isolated LAN: ','')
     v.expect(r'Fingerprint=([A-F0-9:]{95})',timeout=60)
     pinned=v.match[1].lower().replace(':','')
     v.expect(rb'admin ([a-zA-Z0-9_-]{27})'.decode(),timeout=90)
     auth='Basic '+base64.b64encode(('admin:'+v.match[1]).encode()).decode()
     ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
     ctx.check_hostname=False
     ctx.verify_mode=ssl.CERT_NONE
     ctx.minimum_version=ssl.TLSVersion.TLSv1_3
     def request(authorization,method='GET',body=None,token=None):
      c=http.client.HTTPSConnection('127.0.0.1',port+3,context=ctx,timeout=15)
      try:
       c.connect()
       assert hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()==pinned
       headers={'Host':'192.168.10.1:8443','Authorization':authorization}
       if token:headers.update({'Origin':'https://192.168.10.1:8443','X-Token':token})
       c.request(method,'/api' if method=='POST' else '/',body=body,headers=headers)
       r=c.getresponse()
       return r.status,r.read()
      finally:c.close()
     assert request('Basic invalid')[0]==401
     status,page=request(auth)
     assert status==200 and b'id=adapterInventory' in page
     say('Private HTTPS fingerprint verified, unauthorized request rejected and authenticated dashboard served')

     token=re.search(rb'nonce="(.*?)"',page)[1].decode()
     def api(op,value=None,rev=0):
      status,body=request(auth,'POST',json.dumps(dict(op=op,config=value,revision=rev)),token)
      assert status==200,status
      result=json.loads(body)
      assert 'error' not in result,result.get('error')
      return result
     state=api('state');assert state['storage']['state']=='Mounted' and state['storage']['free']>64*1024*1024
     assert state['threat']['nvdCount']==121396 and state['threat']['kevCount']==1882
     assert api('threat_lookup','CVE-2026-0544')['found']
     assert api('threat_lookup','CVE-2021-44228')['knownExploited']
     say('Actual installed ext4 data partition and NVD/KEV lookups verified via authenticated HTTPS')
     c=state['config'];c['dns']=['192.0.2.1'];c.setdefault('advanced',{}).update(dnsBlock=['example.invalid'],
       inspect=dict(assets=[],catalog=[],approved=[],training=[],protocols=['dns','tls']))
     api('preview',c,state['revision'])
     trial=api('apply',c,state['revision'])
     assert trial['inspection']['state']=='Running',trial['inspection']
     assert trial['services']['components']['dns']=='Running',trial['services']
     stable=api('confirm',None,trial['revision'])
     say('Stock DNS/TLS Suricata groups and DNS blocking configuration applied and committed')
     # Query from the isolated LAN through the QEMU UDP forward. No external resolver is contacted.
     for transaction,labels in [(0x2711,('example','invalid')),(0x2712,('sub','example','invalid'))]:
      payload=struct.pack('!HHHHHH',transaction,0x0100,1,0,0,0)+b''.join(bytes([len(label)])+label.encode() for label in labels)+b'\x00'+struct.pack('!HH',1,1)
      with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
       dns.settimeout(8);dns.sendto(payload,('127.0.0.1',port+4))
       try:
        answer=dns.recv(2048)
        assert answer[:2]==payload[:2] and answer[2]&128 and answer[3]&15==3,answer[:12]
       except TimeoutError:
        assert lan_dns_response(payload),'No matching NXDOMAIN reply in actual Ethernet capture'
        say('SLIRP hostfwd timed out; matching NXDOMAIN response verified on the guest LAN wire')
     say('Independent LAN DNS domain and subdomain queries verified NXDOMAIN')
     assert stable['incidents']['history']
     try: api('logout')
     except (OSError,http.client.HTTPException):pass
     v.expect_exact('pr0tect login: ',timeout=40)
     v.sendline('admin');ans('Password: ',word);v.expect_exact('Select option: ')
     v.sendline('4');ans('Press Enter','');v.expect(pexpect.EOF)
    with boot(False) as v:
     v.expect_exact('build 27 | slot A | stable A',timeout=180);ans=login(v)
     v.sendline('3');ans('Management NIC on isolated LAN: ','')
     v.expect(r'Fingerprint=([A-F0-9:]{95})',timeout=60);pinned=v.match[1].lower().replace(':','')
     v.expect(r'admin ([a-zA-Z0-9_-]{27})',timeout=90)
     auth='Basic '+base64.b64encode(('admin:'+v.match[1]).encode()).decode()
     status,page=request(auth);assert status==200
     token=re.search(rb'nonce="(.*?)"',page)[1].decode()
     state=api('state')
     assert state['inspection']['state']=='Running'
     assert state['config']['advanced']['dnsBlock']==['example.invalid']
     assert any('confirm' in row['message'] for row in state['incidents']['history']),state['incidents']
     say('After cold reboot: persistent incident history, configured DNS block and Suricata service restored')

     try: api('logout')
     except (OSError,http.client.HTTPException):pass
     v.expect_exact('pr0tect login: ',timeout=40);v.sendline('admin');ans('Password: ',word)
     v.expect_exact('Select option: ');v.sendline('4');ans('Press Enter','');v.expect(pexpect.EOF)
    if firmware=='bios' and os.environ.get('OVMF'):
     with boot(False,uefi=True) as v:
      v.expect_exact('build 27 | slot A | stable A',timeout=240);ans=login(v)
      assert '192.168.10.1' in qga_addresses()
      say('Same disk boots through OVMF UEFI; administrator and LAN addressing survive')
