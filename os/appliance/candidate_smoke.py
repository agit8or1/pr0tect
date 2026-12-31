"""Install and boot only the checksummed candidate on disposable QEMU disks."""
import argparse
import hashlib
import http.client
import json
import re
import secrets
import socket
import ssl
import tempfile
from pathlib import Path
from urllib.parse import urlencode

import pexpect

from build_candidate import BUILD, sha


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def answer(vm, prompt, value, timeout=180):
    vm.expect_exact(prompt, timeout=timeout)
    vm.sendline(value)


def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def exercise(iso, firmware):
    stage = 'install'
    password = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory(prefix='pr0tect-candidate-') as scratch:
        disk = Path(scratch)/'fresh.raw'
        with disk.open('xb') as f:
            f.truncate(2*1024**3)
        base = ['-machine','q35,accel=tcg','-cpu','max','-m','2048','-smp','2',
                '-display','none','-serial','stdio','-monitor','none','-no-reboot',
                '-drive',f'if=virtio,format=raw,file={disk}']
        if firmware == 'uefi':
            base += ['-drive','if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd']
        port = available_port()
        network = ['-netdev',f'user,id=nic,restrict=on,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:8443',
                   '-device','virtio-net-pci,netdev=nic,mac=52:54:00:31:00:01,romfile=']
        def boot(vm, first):
            vm.expect_exact('serial 115200',timeout=180)
            vm.send('\x1b[B\r')
            vm.expect_exact(f'build {BUILD} | slot A | stable A',timeout=300)
            if first:
                answer(vm,'New password: ',password)
                answer(vm,'Confirm password: ',password)
            answer(vm,'pr0tect login: ','admin')
            answer(vm,'Password: ',password)
            vm.expect_exact('Select option: ')
        def manage(vm):
            vm.sendline('3')
            vm.expect(r'Fingerprint=([A-F0-9:]{95})',timeout=120)
            fp = vm.match[1].replace(':','').lower()
            vm.expect_exact('Use your existing administrator password.',timeout=120)
            authority='10.0.2.15:8443'
            def req(method,path,headers=None,body=None):
                # The enrolled guest's printed fingerprint is verified BEFORE
                # transmitting any request, token, password or cookie.
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version=ssl.TLSVersion.TLSv1_3
                ctx.check_hostname=False
                ctx.verify_mode=ssl.CERT_NONE
                c=http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=20)
                try:
                    c.connect()
                    check(hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()==fp,'TLS pin mismatch')
                    c.request(method,path,headers={'Host':authority,**(headers or {})},body=body)
                    r=c.getresponse()
                    return r.status, r.read().decode(), dict(r.getheaders())
                finally:
                    c.close()
            status,page,headers=req('GET','/')
            check(status==200 and 'Sign in to management' in page and 'WWW-Authenticate' not in headers and 'healthGrid' not in page,'Unauthenticated login page missing')
            csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
            form={'Origin':'https://'+authority,'Content-Type':'application/x-www-form-urlencoded'}
            status,page,headers=req('POST','/login',form,urlencode(dict(username='admin',password='incorrect synthetic password',csrf=csrf)))
            check(status==401 and 'Sign-in failed' in page and 'WWW-Authenticate' not in headers,'Failed-login retry missing')
            status,_,headers=req('POST','/login',form,urlencode(dict(username='admin',password=password,csrf=csrf)))
            check(status==303 and headers.get('Location')=='/','Correct password not accepted')
            cookie=headers['Set-Cookie']
            check(all(x in cookie for x in ('Secure','HttpOnly','SameSite=Strict')),'Session cookie lacks security flags')
            cookie=cookie.split(';',1)[0]
            status,page,_=req('GET','/',{'Cookie':cookie})
            check(status==200 and all(x in page for x in ('healthGrid','adapterInventory','translateBackup(')),'Management dashboard unavailable')
            token=re.search(r'<script nonce="([a-f0-9]+)">',page)[1]
            body=json.dumps({'op':'state','config':None,'revision':0})
            api={'Cookie':cookie,'X-Token':token,'Origin':'https://'+authority,'Content-Type':'application/json'}
            check(req('POST','/api',{k:v for k,v in api.items() if k!='Cookie'},body)[0]==401,'Anonymous API allowed')
            check(req('POST','/api',{**api,'Origin':'https://example.invalid'},body)[0]==403,'Wrong Origin accepted')
            status,data,_=req('POST','/api',api,body)
            check(status==200,'State API failed')
            s=json.loads(data)
            check(s['config'] is None and not s['forward'] and s['mgmt']=='eth0' and s['address']=='10.0.2.15/24' and len(s['nics'])==1,'Unexpected gateway state')
            check(s['managementScope']=='private' and set(s['managementSources'])=={'10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10'},'Private management policy differs')
            status,_,headers=req('POST','/api',api,json.dumps({'op':'logout','config':None,'revision':0}))
            check(status==200 and 'Max-Age=0' in headers.get('Set-Cookie',''),'Logout did not clear cookie')
            answer(vm,'pr0tect login: ','admin',60)
            answer(vm,'Password: ',password)
            vm.expect_exact('Select option: ')
        def spawn(args):
            return pexpect.spawn('qemu-system-x86_64',args,encoding='utf-8',codec_errors='replace',timeout=180)
        try:
            print(f'{firmware}: install exact ISO on a blank 2 GiB disk',flush=True)
            with spawn(base+['-cdrom',str(iso),'-boot','d','-nic','none']) as vm:
                vm.expect_exact('serial 115200',timeout=180)
                vm.send('\x1b[B\r')
                answer(vm,'Proceed with installation? [y/N]: ','y',300)
                vm.expect_exact('Installation verified',timeout=900)
                answer(vm,'Press Enter to power off','',120)
                vm.expect(pexpect.EOF,timeout=120)
            stage='first boot and management setup'
            print(f'{firmware}: enroll and correct invalid management route',flush=True)
            with spawn(base+network) as vm:
                boot(vm,True)
                vm.sendline('9')
                answer(vm,'Management / LAN','')
                answer(vm,'Management IPv4 (CIDR or address): ','10.0.2.15')
                answer(vm,'Subnet mask or prefix [24] (q to cancel): ','')
                answer(vm,'Management gateway (Enter = local only','192.0.2.1')
                vm.expect_exact('Invalid management route:')
                answer(vm,'Management gateway (Enter = local only','10.0.2.2')
                vm.expect_exact('all private LAN and VPN client networks')
                answer(vm,'Save private management profile','y')
                answer(vm,'Press Enter to return to the menu: ','')
                vm.expect_exact('Select option: ')
                check('MANAGEMENT ONLY' in vm.before and '10.0.2.15/24' in vm.before,'Management-only profile missing')
                stage='HTTPS authentication and state'
                manage(vm)
                print(f'{firmware}: form login, TLS pin, API authorization and logout passed',flush=True)
                vm.sendline('8')
                answer(vm,'Type REBOOT: ','REBOOT')
                vm.expect(pexpect.EOF,timeout=120)
            stage='persistence after reboot'
            with spawn(base+network) as vm:
                boot(vm,False)
                check('MANAGEMENT ONLY' in vm.before and '10.0.2.15/24' in vm.before,'Management profile not persisted')
                manage(vm)
                vm.sendline('4')
                answer(vm,'Press Enter','')
                vm.expect(pexpect.EOF,timeout=120)
            print(f'{firmware}: persistent enrollment and management passed',flush=True)
        except Exception as exc:
            # A raw pexpect traceback can contain enrolled credentials or a
            # TLS fingerprint. Print only the stage and exception class.
            raise RuntimeError(f'{firmware}: {stage}: {type(exc).__name__}') from None
    return {'firmware':firmware,'fresh_install':'passed','boot':'passed','management':'passed','reboot':'passed'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate',type=Path)
    args=parser.parse_args()
    manifest=json.loads((args.candidate/'candidate.json').read_text())
    name=manifest['iso']
    check(Path(name).name==name and manifest['build']==BUILD,'Invalid candidate manifest')
    iso=(args.candidate/name).resolve()
    check(iso.stat().st_size==manifest['iso_bytes'] and sha(iso)==manifest['iso_sha256'],'Candidate checksum mismatch')
    results=[exercise(iso,firmware) for firmware in ('bios','uefi')]
    (args.candidate/'verification.json').write_text(json.dumps(dict(source_commit=manifest['source_commit'],iso_sha256=manifest['iso_sha256'],scope='synthetic single NIC QEMU TCG, not production or Proxmox',results=results),indent=2)+'\n')


if __name__=='__main__':
    main()
