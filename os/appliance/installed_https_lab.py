"""Standalone regression. Local host-only forwarded port, isolated guest, no physical disks."""
import argparse, pexpect, secrets, ssl, http.client, hashlib, base64, re, json, shutil, struct, subprocess
from pathlib import Path
parser=argparse.ArgumentParser(description='Isolated Build 31 management HTTPS test; requires exact extracted disk payload and QEMU.')
parser.add_argument('--disk',required=True,help='Fresh extracted installer disk payload (not a physical disk)')
parser.add_argument('--firmware-dir',required=True,help='SeaBIOS/QEMU firmware directory')
parser.add_argument('--workdir',required=True,help='New disposable test output directory')
parser.add_argument('--port',type=int,default=18443)
parser.add_argument('--chromium',help='Optional local Chromium executable for live UI tests')
parser.add_argument('--reject-update',action='store_true',help='Verify untrusted update is rejected without slot changes')
args=parser.parse_args()
work=Path(args.workdir)
work.mkdir(exist_ok=False)
source=Path(args.disk)
if not source.is_file(): raise ValueError('Expected a regular disk image file')
with source.open('rb') as f:
    if hashlib.file_digest(f,'sha256').hexdigest()!='a421d94b508fa5f9e13cd9beca34f877c7bf29a6cb3820195465eed5016ada67':
        raise ValueError('Not the exact verified Build 31 payload')
disk=str(work/'disposable.raw')
shutil.copyfile(source,disk)
with open(disk,'r+b') as f:f.truncate(2*1024**3)
pw=secrets.token_urlsafe(18)
opts=['-machine','pc,accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none','-drive',f'if=virtio,format=raw,file={disk}','-netdev',f'user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:{args.port}-10.0.2.15:8443','-device','virtio-net-pci,netdev=lan,mac=52:54:00:12:34:56,romfile=','-no-reboot','-L',args.firmware_dir]
with pexpect.spawn('qemu-system-x86_64',opts,encoding='utf-8',codec_errors='replace',timeout=180) as v:
    v.logfile_read=open(work/'serial.log','w',buffering=1)
    v.expect_exact('serial 115200'); v.send('\x1b[B\r')
    def send(q,a):v.expect_exact(q);v.sendline(a)
    v.expect_exact('build 31 | slot A | stable A')
    send('New password: ',pw);send('Confirm password: ',pw)
    send('pr0tect login: ','admin');send('Password: ',pw)
    send('Select option: ','9')
    v.expect_exact('Management / LAN')
    v.expect_exact(': ');v.sendline('1')
    v.expect_exact('Management IPv4');v.expect_exact(': ');v.sendline('10.0.2.15/24')
    v.expect_exact('Management gateway');v.expect_exact(': ');v.sendline('')
    send('Save private management profile [y/N]: ','y')
    v.expect_exact('Management settings saved.')
    v.sendline('') # return to main menu if paused
    send('Select option: ','3')
    v.expect(r'sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})')
    fingerprint=v.match.group(1).replace(':','').lower()
    v.expect_exact('https://10.0.2.15:8443/')
    def request(method,path,auth=None,body=None,extra=None):
        conn=http.client.HTTPSConnection('127.0.0.1',args.port,context=ssl._create_unverified_context(),timeout=30)
        conn.connect()
        assert hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()==fingerprint
        headers={'Host':'10.0.2.15:8443'}
        if auth is not None:headers['Authorization']='Basic '+base64.b64encode(('admin:'+auth).encode()).decode()
        headers.update(extra or {})
        conn.request(method,path,body,headers)
        r=conn.getresponse();out=r.status,r.read().decode();conn.close();return out
    assert request('GET','/')[0]==401
    print('PASS anonymous request rejected',flush=True)
    assert request('GET','/','wrong-test-password')[0]==401
    print('PASS wrong password rejected',flush=True)
    status,html=request('GET','/',pw)
    assert status==200 and 'pr0tect' in html.lower()
    print('PASS enrolled password opens real TLS dashboard with verified fingerprint',flush=True)
    assert request('POST','/api',pw,json.dumps({'op':'state'}))[0]==403
    print('PASS API rejects missing CSRF token',flush=True)
    token=re.search(r"'X-Token':'([a-f0-9]{48})'",html)
    assert token, 'Missing API CSRF token'
    if token:
        status,body=request('POST','/api',pw,json.dumps({'op':'state'}),{'Origin':'https://10.0.2.15:8443','X-Token':token.group(1),'Content-Type':'application/json'})
        assert status==200 and isinstance(json.loads(body),dict) and 'error' not in json.loads(body)
        print('State keys:', ', '.join(sorted(json.loads(body))),flush=True)
        print('PASS live state endpoint',flush=True)

    if args.chromium:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=args.chromium,args=['--disable-dev-shm-usage','--no-proxy-server',f'--host-resolver-rules=MAP 10.0.2.15 127.0.0.1:{args.port}'])
            page=browser.new_page(ignore_https_errors=True,http_credentials={'username':'admin','password':pw},viewport={'width':1280,'height':768})
            errors=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            with page.expect_response(lambda r:r.url.endswith('/api') and r.status==200,timeout=20000) as response:
                page.goto('https://10.0.2.15:8443/',wait_until='domcontentloaded',timeout=30000)
            data=response.value.json()
            # The live appliance exposes its actual physical NIC, rather than stub telemetry.
            assert 'eth0' in str(data['nics']) and data['address']=='10.0.2.15/24'
            page.click('#gonetwork')
            assert 'eth0' in page.locator('body').inner_text()
            assert not errors,errors
            print('PASS real browser dashboard API, network tab and NIC display',flush=True)
            browser.close()

    if args.reject_update:
        # Valid header/length/payload digest, invalid signature. The fixture
        # contains no executable kernel or initrd; never try it on a live system.
        payload=b'XY'
        header=struct.pack('>8sQII32s',b'PR0TOS01',32,1,1,hashlib.sha256(payload).digest())
        bundle=header+bytes(64)+payload
        extra={'Origin':'https://10.0.2.15:8443','X-Token':token.group(1),'Content-Type':'application/octet-stream'}
        assert request('POST','/install',pw,bundle)[0]==403
        print('PASS update rejects missing CSRF and origin',flush=True)
        status,body=request('POST','/install',pw,bundle,extra)
        assert status==400 and 'Rejected' in body, (status,body)
        print('PASS invalid signature rejected by real update supervisor',flush=True)
        v.expect_exact('Session ended:')
        send('pr0tect login: ','admin');send('Password: ',pw)
        send('Select option: ','4')
        send('Press Enter to power off','')
        v.expect(pexpect.EOF)

if args.reject_update:
    def mtype(image,path):
        return subprocess.check_output(['mtype','-i',str(image)+'@@1048576',path],timeout=30)
    assert mtype(disk,'::/protect.env')==mtype(source,'::/protect.env')
    for name in ('linux','initrd'):
        for image in (source,disk):
            result=subprocess.run(['mtype','-i',str(image)+'@@1048576','::/B/'+name],
                                   capture_output=True,timeout=30)
            assert result.returncode!=0, 'Unexpected inactive slot image'
        def hash_image(image):
            extract=work/'check-slot'
            subprocess.run(['mcopy','-o','-i',str(image)+'@@1048576','::/A/'+name,str(extract)],check=True,timeout=30)
            with extract.open('rb') as f:
                digest=hashlib.file_digest(f,'sha256').hexdigest()
            extract.unlink()
            return digest
        assert hash_image(source)==hash_image(disk), 'Stable slot modified'
    print('PASS stable kernel/initrd and boot record unchanged, inactive slot empty',flush=True)
