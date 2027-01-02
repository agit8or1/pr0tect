"""End-to-end test of a hash-pinned ISO, disposable VM disks only."""
import argparse,contextlib,hashlib,http.client,json,os,pexpect,re,secrets,shutil,socket,ssl,subprocess,time,warnings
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
for install in (True,False):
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
        v.expect_exact('build 47 | slot A | stable A')
        # Only pre-credential boot text; never publish later console logs.
        if 'IPsec XFRM boot capability verified' not in v.before or 'IPv6 interface addressing disabled' not in v.before:
            print('XFRM pre-auth boot transcript:', repr(v.before[-18000:]), flush=True)
            raise AssertionError('Installed XFRM boot capability not verified')
        print('XFRM pre-auth boot diagnostics:', repr(v.before[-18000:]), flush=True)
        print('PASS',a.mode,'installed XFRM link create/delete before module lockdown',flush=True)
        send('New password: ',pw);send('Confirm password: ',pw)
        send('pr0tect login: ','admin');send('Password: ',pw)
        # Generate a local, disposable OpenVPN credential twice and confirm
        # the second visit returns the same public certificate fingerprint.
        enrolled=[]
        for _ in range(2):
            send('Select option: ','17')
            send('1 OpenVPN certificate and fingerprint   2 Set IPsec key   Enter Back: ','1')
            v.expect(r'sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})')
            enrolled.append(v.match.group(1))
            v.expect_exact('notAfter=')
            send('Exchange fingerprints over a trusted channel. Enter to return: ','')
        assert enrolled[0]==enrolled[1]
        print('PASS',a.mode,'installed OpenVPN local certificate enrollment and repeat fingerprint',flush=True)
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
        def pinned_context(version,ciphers=None):
            # The synthetic VM's certificate is verified against the serial
            # console fingerprint before any successful HTTP request.
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname=False
            ctx.verify_mode=ssl.CERT_NONE
            ctx.minimum_version=ctx.maximum_version=version
            if ciphers:ctx.set_ciphers(ciphers)
            return ctx

        def request(method,path,body=None,extra=None,version=ssl.TLSVersion.TLSv1_2):
            with contextlib.closing(http.client.HTTPSConnection('127.0.0.1',a.port,context=pinned_context(version),timeout=30)) as conn:
                conn.connect()
                assert hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()==fingerprint
                assert conn.sock.version()=={ssl.TLSVersion.TLSv1_2:'TLSv1.2',ssl.TLSVersion.TLSv1_3:'TLSv1.3'}[version]
                if version==ssl.TLSVersion.TLSv1_2:
                    assert conn.sock.cipher()[0] in ('ECDHE-ECDSA-AES128-GCM-SHA256','ECDHE-ECDSA-AES256-GCM-SHA384')
                headers={'Host':'10.0.2.15:8443'}
                headers.update(extra or {})
                conn.request(method,path,body,headers)
                r=conn.getresponse()
                body=r.read()
                assert len(body)==int(r.getheader('Content-Length'))
                return r.status,dict(r.getheaders()),body.decode()

        assert request('GET','/',version=ssl.TLSVersion.TLSv1_3)[0]==200
        # Verify that the actual appliance rejects each restricted connection,
        # not just that the local TLS stack fails to offer it.
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',DeprecationWarning)
            for version in (ssl.TLSVersion.TLSv1,ssl.TLSVersion.TLSv1_1,ssl.TLSVersion.TLSv1_2):
                ctx=pinned_context(version,'ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0')
                try:
                    with socket.create_connection(('127.0.0.1',a.port),timeout=10) as raw:
                        with ctx.wrap_socket(raw,server_hostname='10.0.2.15'):
                            raise AssertionError('Restricted TLS negotiation succeeded')
                except ssl.SSLError:
                    pass
                v.expect(r'Management TLS handshake failed: (UNSUPPORTED_PROTOCOL|VERSION_TOO_LOW|NO_SHARED_CIPHER)',timeout=30)
        print('PASS',a.mode,'installed TLS 1.3, rejects obsolete protocols and CBC-only TLS 1.2 with server diagnostics',flush=True)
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
        assert status==200 and 'Development build 47' in html
        token=re.search(r"'X-Token':'([a-f0-9]{48})'",html)[1]
        assert request('POST','/api','{}',{'Cookie':cookie})[0]==403
        headers={'Cookie':cookie,'Origin':'https://10.0.2.15:8443','X-Token':token,'Content-Type':'application/json'}
        status,_,body=request('POST','/api',json.dumps({'op':'state'}),headers)
        assert status==200 and 'error' not in json.loads(body),body[:200]
        assert json.loads(body)['address']=='10.0.2.15/24'
        print('PASS',a.mode,'real TLS 1.2 HTTPS sign-in page, wrong password, same-origin/CSRF, cookie, authenticated dashboard API',flush=True)
        # Read-only QEMU agent, on the actual virtio channel, no guest exec.
        with socket.create_connection(('127.0.0.1',agent_port),timeout=15) as ga:
            reader=ga.makefile('rb')
            def rpc(cmd):
                ga.sendall(json.dumps({'execute':cmd}).encode()+b'\n')
                return json.loads(reader.readline())
            assert 'return' in rpc('guest-ping')
            assert rpc('guest-get-osinfo')['return']['version-id']=='47'
            adapters=rpc('guest-network-get-interfaces')['return']
            assert any(n['name']=='eth0' and any(ip['ip-address']=='10.0.2.15' for ip in n['ip-addresses']) for n in adapters)
            assert rpc('guest-exec')['error']['class']=='CommandNotFound'
            reader.close()
        print('PASS',a.mode,'live QEMU agent ping, OS version, NIC/address, exec denied',flush=True)
        if a.chromium:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser=p.chromium.launch(executable_path=a.chromium,args=['--disable-dev-shm-usage','--no-proxy-server',f'--host-resolver-rules=MAP 10.0.2.15 127.0.0.1:{a.port}'])
                page=browser.new_page(ignore_https_errors=True,viewport={'width':1280,'height':800})
                errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
                page.goto('https://10.0.2.15:8443/',wait_until='domcontentloaded',timeout=30000)
                assert page.locator('h1').inner_text()=='Sign in to management'
                page.screenshot(path=str(work/'signin.png'))
                page.fill('#username','admin');page.fill('#password',pw)
                with page.expect_response(lambda r:r.url.endswith('/api') and r.status==200,timeout=30000) as response:page.get_by_role('button',name='Sign in').click()
                data=response.value.json();assert 'eth0' in str(data['nics'])
                page.screenshot(path=str(work/'dashboard.png'))
                page.click('#gonetwork')
                assert 'eth0' in page.locator('body').inner_text()
                page.screenshot(path=str(work/'interfaces.png'))
                page.keyboard.press('Control+k')
                page.fill('#settingsQuery','openvpn')
                page.screenshot(path=str(work/'settings-search.png'))
                page.locator('#settingsResults button',has_text='VPN').click()
                assert page.inner_text('#heading')=='VPN'
                page.click('#gooverview')
                page.click('#customizeDashboard')
                page.screenshot(path=str(work/'customize.png'))
                page.get_by_role('checkbox',name='WAN traffic graphs',exact=True).uncheck()
                page.click('#closeWidgets')
                assert not page.is_visible('[data-widget=traffic]')
                assert page.is_visible('#onboard')
                page.click('#theme')
                page.screenshot(path=str(work/'dashboard-light.png'))
                page.click('#gosetup')
                page.screenshot(path=str(work/'setup.png'))
                assert not errors,errors
                print('PASS',a.mode,'interactive browser login (no Basic challenge), dashboard and adapter inventory',flush=True)
                browser.close()
        print('PASS',a.mode,'complete ISO smoke test',flush=True)
