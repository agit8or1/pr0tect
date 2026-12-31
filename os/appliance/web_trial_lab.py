"""Private HTTPS A/B confirmation on a disposable copy of installed33.py's lab fixture.

Use only a fresh one-NIC test installation with its saved 10.0.2.15/24 profile.
This does not exercise signing. The two boot slots intentionally contain the same build.
"""
import argparse
import hashlib,os,secrets,subprocess as sp,sys,json,http.client,ssl,re,pexpect,time
from pathlib import Path
from urllib.parse import urlencode
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--fixture',type=Path,required=True)
parser.add_argument('--workdir',type=Path,required=True)
parser.add_argument('--firmware-dir',type=Path,required=True)
parser.add_argument('--version',type=int,required=True)
parser.add_argument('--port',type=int,default=18745)
a=parser.parse_args()
if not a.fixture.is_file() or a.fixture.stat().st_size!=2*1024**3:
    raise ValueError('Expected a disposable test installation')
fw=a.firmware_dir.resolve()
a.workdir.mkdir(exist_ok=False)
disk=a.workdir.resolve()/'copy.raw'
sp.run(["cp","--sparse=always","--",a.fixture,disk],check=True)
os.chdir(a.workdir)
a.mode='bios'
vol=str(disk)+'@@1048576'
pw=secrets.token_urlsafe(22)
def cp(a,b):sp.run(['mcopy','-o','-i',vol,a,b],check=True)
def seed(name,data):
    Path('seed').write_bytes(data)
    cp('seed','::/'+name)
    Path('seed').unlink()
salt=secrets.token_bytes(16)
seed('admin.bin',salt+hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,600000))
for n in ('linux','initrd'):
    cp('::/A/'+n,'testcopy')
    cp('testcopy','::/B/'+n)
    Path('testcopy').unlink()
def boot(approve):
    seed('protect.env',b'# GRUB Environment Block\nstable=A\ntrial=B\n'.ljust(1024,b'#'))
    agent_port=a.port+100
    opts=['-machine',('q35' if a.mode=='uefi' else 'pc')+',accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none','-drive',f'if=virtio,format=raw,file={disk}','-no-reboot','-L',str(fw),
          '-netdev',f'user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:{a.port}-10.0.2.15:8443','-device','virtio-net-pci,netdev=lan,mac=52:54:00:12:34:56,romfile=','-device','virtio-serial-pci','-chardev',f'socket,id=ga,host=127.0.0.1,port={agent_port},server=on,wait=off','-device','virtserialport,chardev=ga,name=org.qemu.guest_agent.0']
    with pexpect.spawn('qemu-system-x86_64',opts,encoding='utf-8',codec_errors='replace',timeout=360) as v:
        v.expect_exact('serial 115200');v.send('\x1b[B\r')
        v.expect_exact(f'build {a.version} | slot B | stable A')
        v.expect_exact('System trial.')
        v.expect(r'sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})')
        fingerprint=v.match.group(1).replace(':','').lower()
        v.expect_exact('https://10.0.2.15:8443/')
        print('PASS',a.mode,'private trial listener started',flush=True)
        def request(method,path,body=None,extra=None):
            conn=http.client.HTTPSConnection('127.0.0.1',a.port,context=ssl._create_unverified_context(),timeout=30)
            conn.connect()
            assert hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()==fingerprint
            headers={'Host':'10.0.2.15:8443'}
            headers.update(extra or {})
            conn.request(method,path,body,headers)
            r=conn.getresponse();out=r.status,dict(r.getheaders()),r.read().decode();conn.close();return out
        status,h,html=request('GET','/')
        assert status==200 and 'Sign in to management' in html and 'WWW-Authenticate' not in h
        assert 'X-Token' not in html and 'id=metrics' not in html
        assert request('POST','/api','{}')[0]==401
        csrf=re.search(r'name="csrf" value="([0-9a-f]+)"',html)[1]
        form={'username':'admin','password':'incorrect fixture','csrf':csrf}
        headers={'Origin':'https://10.0.2.15:8443','Content-Type':'application/x-www-form-urlencoded'}
        assert request('POST','/login',urlencode(form),{**headers,'Origin':'https://example.invalid'})[0]==403
        status,h,html=request('POST','/login',urlencode(form),headers)
        assert status==401 and 'Sign-in failed' in html and 'WWW-Authenticate' not in h
        form['password']=pw
        status,h,_=request('POST','/login',urlencode(form),headers)
        assert status==303 and all(x in h['Set-Cookie'] for x in ('__Host-pr0tect=','Secure','HttpOnly','SameSite=Strict'))
        cookie=h['Set-Cookie'].split(';')[0]
        status,h,html=request('GET','/',extra={'Cookie':cookie})
        assert status==200 and f'Development build {a.version}' in html
        token=re.search(r"'X-Token':'([a-f0-9]{48})'",html)[1]
        assert request('POST','/api','{}',{'Cookie':cookie})[0]==403
        headers={'Cookie':cookie,'Origin':'https://10.0.2.15:8443','X-Token':token,'Content-Type':'application/json'}
        status,_,body=request('POST','/api',json.dumps({'op':'state'}),headers)
        assert status==200 and 'error' not in json.loads(body),body[:200]
        assert json.loads(body)['address']=='10.0.2.15/24'
        assert json.loads(body)['systemTrial']==[a.version,'B']
        def rpc(op,config=None):
            return json.loads(request('POST','/api',json.dumps(dict(op=op,config=config)),headers)[2])
        assert 'error' in rpc('confirm_system',[a.version,'A'])
        if approve:
            result=rpc('confirm_system',[a.version,'B'])
            assert 'error' not in result and 'systemTrial' not in result,result.get('error')
            assert 'error' in rpc('confirm_system',[a.version,'B'])
        rpc('logout')
        if not approve:v.expect(pexpect.EOF)
    env=sp.check_output(['mtype','-i',vol,'::/protect.env'])
    assert (b'stable=B\n' if approve else b'stable=A\n') in env and b'trial=none\n' in env
    print('PASS real private HTTPS '+('confirmation and replay rejection' if approve else 'logout rollback'),flush=True)
boot(False)
boot(True)
