"""Single-NIC acceptance against a byte-verified disposable Build 28 disk.
Requires QEMU and pexpect; all networking is restricted to an isolated guest.
Set LAB_VERIFIED_DISK to the exact clean 1281 MiB disk image.
"""
import base64, hashlib, http.client, json, re, secrets, ssl, os, tempfile, shutil
from pathlib import Path
import pexpect
# Seed must be the unmodified image extracted from the exact ISO or a
# freshly installed disk before enrollment. Never run against a real disk.
root=Path(__file__).resolve().parent
q=os.environ.get('QEMU','qemu-system-x86_64')
seed=Path(os.environ['LAB_VERIFIED_DISK'])
expected=os.environ.get('LAB_VERIFIED_DISK_SHA256','82432e17d139a71bfaf1abbf729d953c960d206b03f346ad8e7c1cb139deca31')
temp=tempfile.TemporaryDirectory()
disk=Path(temp.name)/'single-nic.raw'
h=hashlib.sha256()
with seed.open('rb') as src,disk.open('xb') as out:
    remaining=1343225856
    while remaining:
        data=src.read(min(remaining,1024*1024))
        if not data: raise ValueError('Seed image too short')
        h.update(data); remaining-=len(data)
        if not any(data):out.seek(len(data),1)
        else:out.write(data)
    out.truncate(2*1024**3)
assert h.hexdigest()==expected,'Incorrect seed digest'
port=int(os.environ.get('LAB_PORT','18443'))
word=secrets.token_urlsafe(22)
opts=['-machine','pc,accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none','-drive',f'if=virtio,format=raw,file={disk}','-netdev',f'user,id=nic,restrict=on,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:8443','-device','virtio-net-pci,netdev=nic,mac=52:54:00:28:00:01,romfile=','-no-reboot']
if os.environ.get('QEMU_DATA'):opts+=['-L',os.environ['QEMU_DATA']]
def say(msg): print(msg,flush=True)
def ans(v,prompt,value):v.expect_exact(prompt);v.sendline(value)
def boot(v,first):
  v.expect_exact('serial 115200',timeout=180);v.send('\x1b[B\r')
  if first:
    ans(v,'New password: ',word);ans(v,'Confirm password: ',word)
  ans(v,'pr0tect login: ','admin');ans(v,'Password: ',word)
  v.expect_exact('Select option: ')
  assert '1 network adapter(s) detected' in v.before,v.before
def req(method,path,passwd,headers=None,body=None,fp=None):
  c=http.client.HTTPSConnection('127.0.0.1',port,context=ssl._create_unverified_context(),timeout=15)
  c.connect()
  assert fp==hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
  h={'Host':'10.0.2.15:8443','Authorization':'Basic '+base64.b64encode(('admin:'+passwd).encode()).decode()}
  h.update(headers or {})
  c.request(method,path,body=body,headers=h);r=c.getresponse();status,data=r.status,r.read().decode();c.close();return status,data
def manage(v):
  v.sendline('3')
  v.expect(r'Fingerprint=([A-F0-9:]{95})',timeout=60)
  fp=v.match[1].replace(':','').lower()
  v.expect_exact('Use your existing administrator password.',timeout=120)
  code,_=req('GET','/','incorrect password here',fp=fp);assert code==401,code
  code,page=req('GET','/',word,fp=fp);assert code==200,code
  token=re.search(r'<script nonce="([a-f0-9]+)">',page)[1]
  params={'Origin':'https://10.0.2.15:8443','X-Token':token,'Content-Type':'application/json'}
  code,data=req('POST','/api',word,params,json.dumps({'op':'state','config':None,'revision':0}),fp)
  assert code==200,code
  s=json.loads(data)
  assert s['config'] is None and not s['forward'] and s['mgmt']=='eth0' and s['address']=='10.0.2.15/24' and len(s['nics'])==1,s
  assert s['nics'][0]['ipv4']==['10.0.2.15/24'] and s['nics'][0]['carrier']==1,s['nics']
  assert any('eth0' in c['interfaces'] for c in s['hardware']['controllers']),s['hardware']
  say('Actual HTTPS: wrong password denied; enrolled password accepted; TLS fingerprint verified; hardware and IPv4 API correct; no forwarding')
  code,_=req('POST','/api',word,params,json.dumps({'op':'logout','config':None,'revision':0}),fp)
  assert code==200,code
  v.expect_exact('pr0tect login: ',timeout=30);v.sendline('admin');ans(v,'Password: ',word);v.expect_exact('Select option: ')
with pexpect.spawn(q,opts,encoding='utf-8',timeout=180) as v:
  boot(v,True)
  v.sendline('1');v.expect_exact('Press Enter to return to the menu: ')
  assert all(x in v.before for x in ('Admin down','HARDWARE / Detected controllers','virtio_net','PCI 0000:','Disk vda')), 'Missing inventory details'
  say('One NIC inventory includes administrative-down status, driver, PCI controller and storage')
  v.sendline('');v.expect_exact('Select option: ');v.sendline('9')
  ans(v,'Management / LAN','')
  ans(v,'Management IPv4 (CIDR or address): ','10.0.2.15')
  ans(v,'Subnet mask or prefix [24] (q to cancel): ','')
  ans(v,'Management gateway (Enter = local only','')
  ans(v,'Save private management profile','y')
  ans(v,'Press Enter to return to the menu: ','');v.expect_exact('Select option: ')
  assert 'MANAGEMENT ONLY' in v.before and '10.0.2.15/24' in v.before,v.before
  say('Single NIC setup saved persistent IP with default /24; no WAN required')
  manage(v)
  v.sendline('8');ans(v,'Type REBOOT: ','REBOOT');v.expect(pexpect.EOF)
with pexpect.spawn(q,opts,encoding='utf-8',timeout=180) as v:
  boot(v,False);assert 'MANAGEMENT ONLY' in v.before and '10.0.2.15/24' in v.before,v.before
  say('Management address and administrator password survived reboot')
  manage(v)
  v.sendline('4');ans(v,'Press Enter','');v.expect(pexpect.EOF)
say('PASS')
