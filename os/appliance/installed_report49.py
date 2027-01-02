"""Build 49 installed report import, authorization and cold-boot persistence; disposable VM only."""
import argparse,contextlib,hashlib,http.client,json,os,pexpect,re,secrets,shutil,socket,ssl,subprocess,time
from pathlib import Path
from urllib.parse import urlencode
parser=argparse.ArgumentParser()
parser.add_argument('--mode',choices=('bios','uefi'),required=True)
parser.add_argument('--iso',required=True,type=Path)
parser.add_argument('--sha',required=True)
parser.add_argument('--firmware-dir',required=True,type=Path)
parser.add_argument('--ovmf-code',type=Path)
parser.add_argument('--ovmf-vars',type=Path)
parser.add_argument('--workdir',required=True,type=Path)
parser.add_argument('--port',required=True,type=int)
parser.add_argument('--chromium')
a=parser.parse_args()
iso=a.iso.resolve();work=a.workdir.resolve();fw=a.firmware_dir.resolve()
assert iso.is_file()
with iso.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==a.sha
work.mkdir()
disk=work/'fresh.raw'
with disk.open('xb') as f:f.truncate(2*1024**3)
if a.mode=='uefi':shutil.copyfile(a.ovmf_vars,work/'vars.fd')
agent_port=a.port+100
pw=secrets.token_urlsafe(24)
expected = None
for phase in ("install","setup","readback"):
    install=phase=="install"
    opts=['-machine',('q35' if a.mode=='uefi' else 'pc')+',accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none','-drive',f'if=virtio,format=raw,file={disk}','-no-reboot','-L',str(fw),
          '-netdev',f'user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:{a.port}-10.0.2.15:8443','-device','virtio-net-pci,netdev=lan,mac=52:54:00:12:34:56,romfile=','-device','virtio-serial-pci','-chardev',f'socket,id=ga,host=127.0.0.1,port={agent_port},server=on,wait=off','-device','virtserialport,chardev=ga,name=org.qemu.guest_agent.0']
    if a.mode=='uefi':opts+=['-drive',f'if=pflash,format=raw,readonly=on,file={a.ovmf_code}','-drive',f'if=pflash,format=raw,file={work/"vars.fd"}']
    if install:opts+=['-cdrom',str(iso),'-boot','d']
    with pexpect.spawn('qemu-system-x86_64',opts,encoding='utf-8',codec_errors='replace',timeout=360) as v:
        v.logfile_read=open(work/('install.log' if install else 'boot.log'),'w',buffering=1)
        v.expect_exact('serial 115200');v.send('\x1b[B\r')
        def send(q,val):v.expect_exact(q);v.sendline(val)
        if install:
            v.expect_exact('QEMU Guest Agent channel detected')
            send('Proceed with installation? [y/N]: ','y')
            v.expect_exact('Installation verified')
            send('Press Enter to power off','')
            v.expect(pexpect.EOF)
            print('PASS',a.mode,'ISO optical install and exact disk readback',flush=True)
            continue
        v.expect_exact('build 49 | slot A | stable A')
        if phase=='setup':
            send('New password: ',pw);send('Confirm password: ',pw)
        send('pr0tect login: ','admin');send('Password: ',pw)
        if phase=='setup':
            send('Select option: ','9')
            v.expect_exact('Management / LAN');v.expect_exact(': ');v.sendline('1')
            v.expect_exact('Management IPv4');v.expect_exact(': ');v.sendline('10.0.2.15/24')
            v.expect_exact('Management gateway');v.expect_exact(': ');v.sendline('10.0.2.2')
            v.expect_exact('all private LAN and VPN client networks')
            send('Save private management profile [y/N]: ','y')
            v.expect_exact('Management settings saved.')
            v.sendline('')
        send('Select option: ','3')
        v.expect(r'sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})')
        fingerprint=v.match.group(1).replace(':','').lower()
        v.expect_exact('https://10.0.2.15:8443/')
        print('PASS',a.mode,'installed console, admin login, NIC selection and automatic private gateway scope',flush=True)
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
        assert status==200 and 'Development build 49' in html
        token=re.search(r"'X-Token':'([a-f0-9]{49})'",html)[1]
        assert request('POST','/api','{}',{'Cookie':cookie})[0]==403
        headers={'Cookie':cookie,'Origin':'https://10.0.2.15:8443','X-Token':token,'Content-Type':'application/json'}
        status,_,body=request('POST','/api',json.dumps({'op':'state'}),headers)
        assert status==200 and 'error' not in json.loads(body),body[:200]
        assert json.loads(body)['address']=='10.0.2.15/24'
        print('PASS',a.mode,'real HTTPS sign-in page, wrong password, same-origin/CSRF, cookie, authenticated dashboard API',flush=True)
        # Read-only QEMU agent, on the actual virtio channel, no guest exec.
        with socket.create_connection(('127.0.0.1',agent_port),timeout=15) as ga:
            reader=ga.makefile('rb')
            def rpc(cmd):
                ga.sendall(json.dumps({'execute':cmd}).encode()+b'\n')
                return json.loads(reader.readline())
            assert 'return' in rpc('guest-ping')
            assert rpc('guest-get-osinfo')['return']['version-id']=='49'
            adapters=rpc('guest-network-get-interfaces')['return']
            assert any(n['name']=='eth0' and any(ip['ip-address']=='10.0.2.15' for ip in n['ip-addresses']) for n in adapters)
            assert rpc('guest-exec')['error']['class']=='CommandNotFound'
            reader.close()
        print('PASS',a.mode,'live QEMU agent ping, OS version, NIC/address, exec denied',flush=True)
        def api(op,config=None):
            payload={'op':op}
            if config is not None:payload['config']=config
            code,_,raw=request('POST','/api',json.dumps(payload),headers)
            assert code==200,code
            return json.loads(raw)
        def reference_state(result):
            return {k:result.get(k) for k in ('config','forward','updateTrust')},result['threat']['sources']
        def report_fields(result):
            threat=result['threat']
            assert threat['automaticSync'] is False
            return [{k:r[k] for k in ('id','count','sha256','published','lastSync','lastAttempt','lastError','mode')}
                    for r in threat['workstation']['sources']]
        state=api('state')
        assert state['role']=='admin'
        assert state['updateTrust']['sha256']=='cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593'
        if phase=='setup':
            assert report_fields(state)==[]
            now=int(time.time())-60
            rows=[dict(id=key,count=i+11,sha256=hashlib.sha256(key.encode()).hexdigest(),
                       published=None if key=='tor' else now-10,lastSync=now,lastAttempt=now,lastError=None)
                  for i,key in enumerate(('kev','drop4','drop6','feodo','tor'))]
            rows[0].update(name='<script>fixture</script>',state='Enforced',url='https://example.invalid/')
            rows[1]['lastError']='fixture-error-do-not-retain'
            payload=json.dumps(dict(op='threat_report_import',config=rows))
            assert request('POST','/api',payload,{k:x for k,x in headers.items() if k!='Cookie'})[0]==401
            assert request('POST','/api',payload,{**headers,'Origin':'https://example.invalid'})[0]==403
            result=api('threat_report_import',rows)
            assert 'error' not in result,result.get('error')
            assert reference_state(result)==reference_state(state)
            expected=report_fields(result)
            assert [r['id'] for r in expected]==['kev','drop4','drop6','feodo','tor']
            assert [r['count'] for r in expected]==list(range(11,16))
            assert all(r['mode']=='workstation report' for r in expected)
            assert expected[1]['lastError']=='Sync failed on workstation'
            assert 'fixture-error-do-not-retain' not in json.dumps(result)
            assert '<script>fixture</script>' not in json.dumps(result)
            conflict=[dict(r) for r in rows];conflict[0]['count']+=1
            rejected=api('threat_report_import',conflict)
            assert 'Conflicting report' in rejected.get('error',''),rejected
            assert report_fields(api('state'))==expected
            print('PASS',a.mode,'real private HTTPS report import, unauthorized/origin rejection, sanitization, conflict rejection, unchanged policy and trust',flush=True)
        else:
            assert report_fields(state)==expected
            print('PASS',a.mode,'cold boot and fresh HTTPS session retained exact normalized report and public trust',flush=True)
        assert api('logout')=={}
        send('pr0tect login: ','admin');send('Password: ',pw)
        if phase=='setup':
            # Owner can select a real restricted viewer maintenance session.
            send('Select option: ','11')
            v.expect(r'sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})')
            fingerprint=v.match.group(1).replace(':','').lower()
            v.expect_exact('https://10.0.2.15:8443/')
            status,_,html=request('GET','/')
            assert status==200 and 'Sign in to management' in html
            csrf=re.search(r'name="csrf" value="([0-9a-f]+)"',html)[1]
            status,h,_=request('POST','/login',urlencode(dict(username='viewer',password=pw,csrf=csrf)),
                               {'Origin':'https://10.0.2.15:8443','Content-Type':'application/x-www-form-urlencoded'})
            assert status==303,status
            cookie=h['Set-Cookie'].split(';')[0]
            status,_,html=request('GET','/',extra={'Cookie':cookie})
            assert status==200
            token=re.search(r"'X-Token':'([a-f0-9]{49})'",html)[1]
            headers={'Cookie':cookie,'Origin':'https://10.0.2.15:8443','X-Token':token,'Content-Type':'application/json'}
            state=api('state')
            assert state['role']=='viewer'
            assert report_fields(state)==expected
            denied=api('threat_report_import',conflict)
            assert 'Read-only session' in denied.get('error',''),denied
            assert report_fields(api('state'))==expected
            assert api('logout')=={}
            send('pr0tect login: ','admin');send('Password: ',pw)
            print('PASS',a.mode,'installed viewer cannot mutate imported intelligence metadata',flush=True)
        send('Select option: ','4')
        send('Power off this appliance [y/N]: ','y')
        send('Press Enter to power off','')
        v.expect(pexpect.EOF,timeout=60)
print('PASS',a.mode,'installed metadata lifecycle and access boundary',flush=True)
