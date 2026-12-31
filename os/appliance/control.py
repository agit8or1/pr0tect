"""Offline console supervisor. Only fixed, verified OS slots can be written."""
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

sys.path.insert(0, '/')
import ui, router, json, select, console, operators, incidents, guest_agent, storage

alerts = incidents.Incidents(storage.ROOT / "incidents.json" if storage.status()["state"]=="Mounted" else None)

BOOT = Path('/boot')
ENV = BOOT / 'protect.env'
VERSION = int(Path('/version').read_text())
SLOT = re.search(r'\bslot=([AB])\b', Path('/proc/cmdline').read_text())[1]
os.environ['OPENSSL_CONF'] = '/dev/null'


def run(*args):
    subprocess.run(args, check=True, timeout=30)


@contextmanager
def writable():
    run('mount', '-o', 'remount,rw,nodev,nosuid,noexec', '/boot')
    try:
        yield
    finally:
        os.sync()
        run('mount', '-o', 'remount,ro,nodev,nosuid,noexec', '/boot')


def set_boot(stable, trial='none'):
    contents = f'# GRUB Environment Block\nstable={stable}\ntrial={trial}\n'.encode().ljust(1024, b'#')
    with ENV.open('r+b', buffering=0) as f:
        if f.write(contents) != 1024:
            raise OSError('boot record write failed')
        os.fsync(f.fileno())


def stage(data):
    magic, version, klen, ilen, digest = struct.unpack('>8sQII32s', data[:56])
    if (magic != b'PR0TOS01' or version <= VERSION or not klen or not ilen
            or len(data) != 120 + klen + ilen or hashlib.sha256(data[120:]).digest() != digest):
        raise ValueError('Invalid image or version')
    Path('/run/header').write_bytes(data[:56])
    Path('/run/signature').write_bytes(data[56:120])
    run('openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', '/trust.pem', '-rawin',
        '-in', '/run/header', '-sigfile', '/run/signature')
    target = 'B' if SLOT == 'A' else 'A'
    with writable():
        target_dir=BOOT / target
        # Retained inactive files can be removed only after signature
        # verification. Never touch the stable slot on a space failure.
        available=os.statvfs(BOOT)
        reclaim=sum((target_dir/n).stat().st_size for n in ('linux','initrd') if (target_dir/n).exists())
        if available.f_bavail*available.f_frsize+reclaim < klen+ilen+4*1024*1024:
            raise ValueError('Inactive slot has insufficient storage')
        for n in ('linux','initrd'):
            (target_dir/n).unlink(missing_ok=True)
        for filename, blob in [('linux', data[120:120+klen]), ('initrd', data[120+klen:])]:
            path = BOOT / target / filename
            path.write_bytes(blob)
            os.sync()
            if path.read_bytes() != blob:
                raise OSError('readback failed')
        set_boot(SLOT, target)


def receive(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(min(65536, size - len(buf)))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return buf


def confirm_system(request,role,actor,recovery,deadline):
    global stable
    if (role!='admin' or actor!='admin' or recovery or SLOT==stable or net.until
            or time.monotonic()>=deadline or request.get('config')!=[VERSION,SLOT]):
        raise ValueError('Invalid trial confirmation')
    with writable():
        set_boot(SLOT)
        if b'stable='+SLOT.encode()+b'\n' not in ENV.read_bytes():
            raise OSError('Boot record readback failed')
    stable=SLOT
    alerts.event('Owner confirmed system build '+str(VERSION))


def session(parent,role,actor,deadline,recovery=False):
    while time.monotonic()<deadline:
        if net.until and time.monotonic()>=net.until:
            net.rollback()
        if not select.select([parent], [], [], 1)[0]:
            continue
        parent.settimeout(5)
        size=int.from_bytes(receive(parent,4),'big')
        if size==0:
            if role!='admin' or recovery or SLOT!=stable:
                raise ValueError('Updates require private management')
            if net.until:
                raise ValueError('Resolve trial first')
            size=int.from_bytes(receive(parent,4),'big')
            if not 120<size<=ui.LIMIT:
                raise ValueError('Invalid update size')
            parent.settimeout(90)
            stage(receive(parent,size))
            return True
        if size>32768:
            raise ValueError('Request too large')
        try:
            request=json.loads(receive(parent,size))
            if net.until and time.monotonic()>=net.until:
                net.rollback()
            if time.monotonic() >= deadline:
                return False
            if request['op']=='logout':
                parent.sendall((2).to_bytes(4,'big')+b'{}')
                return False
            if recovery and request['op'] not in ('state','threat_lookup','ack','preferences','account'):
                raise ValueError('Network changes require the local console or private management')
            if request['op']=='confirm_system':
                confirm_system(request,role,actor,recovery,deadline)
                request={'op':'state'}
            elif SLOT!=stable and request['op']!='state':
                raise ValueError('Confirm this system trial first')
            result=operators.dispatch(net,alerts,actor,role,request,writable,deadline)
            if SLOT!=stable:
                result['systemTrial']=[VERSION,SLOT]
                result['trialSeconds']=max(0,int(deadline-time.monotonic()))
        except (ValueError,KeyError,TypeError,RecursionError,OSError,subprocess.SubprocessError) as e:
            result={'error':str(e)[:200]}
        data=json.dumps(result).encode()
        parent.sendall(len(data).to_bytes(4,'big')+data)
    return False


def maintain(actor,role,lan_only,wan_session=None):
    names = router.ports()
    gateway,remote=None,()
    # The configured LAN is the normal management path; only explicitly
    # selected isolated management profiles are accepted without routing.
    if wan_session:
        nic,address=wan_session['nic'],wan_session['address']
        gateway,remote=wan_session['gateway'],(wan_session['source'],)
    elif net.live:
        nic=net.live['lan']
        address=net.live['lanIP']
    elif lan_only:
        raise ValueError('A configured LAN is required for viewer access')
    else:
        profile=console.management_profile(router)
        if not profile and SLOT!=stable: raise ValueError("No private management profile")
        if not profile:
            if not console.setup_management(net,router): return
            profile=console.management_profile(router)
        if not profile: raise ValueError('Management NIC is no longer present')
        nic,address=profile['nic'],profile['address']
        gateway,remote=router.management_route(router.address(address),profile.get('gateway',''),profile.get('sources',[]))
    base,sep,tag=nic.partition('.')
    shared=bool(net.live and (net.live['lan']==nic or wan_session and net.live['wan']==nic))
    iface=router.address(address)
    if not wan_session and not any(iface.network.subnet_of(ipaddress.ip_network(net))
               for net in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']):
        raise ValueError('Private subnet required')
    if net.live and not wan_session:
        router.validate(net.live,router.ports(),(nic,iface,remote))
    ip = str(iface.ip)
    run('openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-noenc', '-subj', '/CN=pr0tect', '-days', '1', '-addext', 'subjectAltName=IP:' + ip,
        '-keyout', '/run/key', '-out', '/run/cert')
    run('openssl', 'x509', '-in', '/run/cert', '-noout', '-fingerprint', '-sha256')
    # Reuse the enrolled local owner password, not a printed temporary token.
    # MFA-protected and delegated accounts retain the local-MFA-gated token
    # instead of weakening MFA to password-only network authentication.
    verifier=console.DB.read_bytes() if actor=='admin' and not console.DB.with_suffix('.otp').exists() else None
    password = None if verifier else secrets.token_urlsafe(20)
    minutes=5 if SLOT!=stable else 60 if wan_session else operators.settings()['minutes']
    print(f'Verify fingerprint first. Maintenance expires in {minutes} minutes.')
    parent, child = socket.socketpair()
    created=False
    ok = False
    pid = None
    installed_routes=[]
    try:
        if sep:
            run('/usr/bin/ip','link','add','link',base,'name',nic,'type','vlan','id',tag)
            created=True
            run('ip','link','set',base,'up')
        if not shared:
            run('ip','addr','add',str(iface),'dev',nic)
        net.mgmt=(nic,iface,remote,'wan') if wan_session else (nic,iface,remote)
        router.nft(net.live,net.mgmt,bootstrap={'wan':nic} if wan_session and not shared else None,offline=net.wan_pending)
        run('ip', 'link', 'set', nic, 'up')
        for source in remote:
            if wan_session and (shared or source.subnet_of(iface.network)): continue
            router.ipcmd('route','add',str(source),'via',str(gateway),'dev',nic)
            installed_routes.append(source)
        # Report observed link and source scope, not merely an advertised URL.
        row=next((r for r in router.interface_inventory() if r['name']==base),{})
        print(f'Link {base}: {row.get("linkStatus","unknown")} | IPv4 {iface}',flush=True)
        print('Allowed HTTPS source networks: '+', '.join(map(str,router.mgmt_sources(net.mgmt))),flush=True)
        if wan_session: print('WAN recovery: one trusted source only; closes after 60 minutes. Network changes use local/private console.',flush=True)
        elif gateway: print('Return routes via '+str(gateway)+' (no default route added).',flush=True)
        else: print('Local subnet only. For VPN/routed clients, use option 9 to set a gateway.',flush=True)
        if not wan_session: print('Ping and HTTPS are allowed during this session. If ping fails, test from the same subnet, then check upstream routing and TCP 8443.',flush=True)
        deadline=time.monotonic()+minutes*60
        alerts.event(actor+' opened '+role+' HTTPS')
        pid = os.fork()
        if not pid:
            parent.close()
            try:
                ui.serve(ip, VERSION, SLOT, password, child,role,deadline,verifier=verifier)
            except Exception as exc:
                print(type(exc).__name__, str(exc)[:100], flush=True)
            os._exit(0)
        child.close()
        signal.alarm(0)
        ok=session(parent,role,actor,deadline,recovery=bool(wan_session))
    finally:
        signal.alarm(0)
        if pid:
            try:
                parent.sendall(b'1' if ok else b'0')
                time.sleep(2)
            except OSError:
                pass
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        parent.close()
        child.close()
        if net.until:
            net.rollback()
        net.mgmt=None
        router.nft(net.live,None,offline=net.wan_pending)
        for source in installed_routes:
            try: router.ipcmd('route','del',str(source),'via',str(gateway),'dev',nic)
            except subprocess.SubprocessError: print('Management route cleanup failed: '+str(source),flush=True)
        if created:
            run('/usr/bin/ip','link','del',nic)
        if (not sep or created) and not shared and (not net.live or net.live['lan']!=base):
            run('ip','link','set',base,'down')
            run('ip','addr','flush','dev',base)
        Path('/run/key').unlink(missing_ok=True)
    if ok:
        print('Trial staged. Restarting.', flush=True)
        run('reboot', '-f')


def wan_maintain(actor):
    """Explicit console-only, source-pinned WAN access; no persistent opening."""
    console.section('TEMPORARY WAN ACCESS / 60 minutes')
    if net.wan_pending:
        raise ValueError('WAN lease pending. Retry DHCP with option 14 first.')
    if net.live:
        nic=net.live['wan']
        address,gateway=net.live['wanIP'],net.live['gateway']
    else:
        nics=router.ports()
        if not nics: raise ValueError('No detected network adapter')
        nic=console.choose_nic(nics,'WAN / DHCP',default=next(iter(nics)) if len(nics)==1 else None)
        if not nic: return
    print('A temporary HTTPS listener is restricted to one administrator IPv4, not the entire WAN.')
    source_text=input('Administrator source IPv4 as seen on WAN (q to cancel): ').strip()
    if source_text.lower()=='q': return
    source=router.wan_admin_source(source_text)
    if not console.yes('Open WAN HTTPS for 60 minutes for '+str(source)): return
    signal.alarm(0)
    client=None
    try:
        if not net.live:
            print('Acquiring WAN DHCP lease (up to 48 seconds)...',flush=True)
            router.nft(None,None,bootstrap={'wan':nic})
            client,lease=router.edge.acquire({'wan':nic})
            address,gateway=lease['wanIP'],lease['gateway']
        iface=router.address(address)
        if source.network_address==iface.ip: raise ValueError('Administrator source cannot be the appliance IP')
        maintain(actor,'admin',False,wan_session=dict(nic=nic,address=address,gateway=ipaddress.IPv4Address(gateway),source=source))
    finally:
        if not net.live:
            router.lan.stop(client)
            router.FLAG.write_text('0')
            router.nft(None,None)
            router.ipcmd('link','set',nic,'down')
            router.ipcmd('addr','flush','dev',nic)


def expired(*args):
    raise TimeoutError


signal.signal(signal.SIGALRM, expired)
try:
    net=router.Router(writable)
except (OSError, subprocess.SubprocessError):
    print('Firewall unavailable. Networking remains off.', flush=True)
    if b'stable=' + SLOT.encode() + b'\n' not in ENV.read_bytes():
        run('reboot', '-f')
    sys.exit(1)
# Only a named hypervisor agent channel enables the restricted helper.
try:
    net.guest=guest_agent.start()
except OSError:
    net.guest=None
print('Virtualization:',guest_agent.dmi()['platform'],'| Guest agent:', 'starting (read-only)' if net.guest else 'not connected',flush=True)
stable = re.search(rb'\nstable=([AB])\n', ENV.read_bytes())[1].decode()
print(f'pr0tect OS | lab build {VERSION} | slot {SLOT} | stable {stable}', flush=True)
if SLOT!=stable:
    print('System trial. Confirm in private HTTPS within five minutes or the appliance rolls back.',flush=True)
    try:
        signal.alarm(120)
        if console.DB.with_suffix('.otp').exists():
            actor,role=console.login(writable,alerts,operators.settings()['failures'],True)
            if (actor,role)!=('admin','admin'):
                raise ValueError('Owner required')
        elif not console.DB.exists():
            raise ValueError('No enrolled owner')
        maintain('admin','admin',False)
    finally:
        signal.alarm(0)
        if SLOT!=stable:
            run('reboot','-f')
            sys.exit(1)
while True:
    prefs=operators.settings()
    actor,role=console.login(writable,alerts,prefs['failures'],False)
    signal.alarm(0)
    try:
        while True:
            signal.alarm(prefs['idle']*60)
            action=console.menu(VERSION,SLOT,net,actor,role,prefs['idle'])
            if role=='viewer' and action not in ('0','11','16'):
                raise ValueError('Read-only user')
            if actor!='admin' and action in ('7','10','13','15','17'):
                raise ValueError('Owner required')
            if action=='13':
                alerts.event('Owner added '+operators.create(writable))
                break
            if action=='0':
                break
            if action=='1':
                console.interface_status(router.interface_inventory(),net.live)
                console.hardware_status(router)
                input('Press Enter to return to the menu: ')
            elif action=='2':
                run('/usr/bin/ip','route')
                input('Press Enter to return to the menu: ')
            elif action=='10':
                print('MFA enrolled' if console.factor(writable,True) else 'Code rejected')
                break
            elif action=='12':
                if input('Isolate the previous gateway first. Type FENCED: ')=='FENCED':
                    net.promote()
            elif action in ('3','11'):
                try:
                    maintain(actor,'viewer' if action=='11' else 'admin',role=='viewer')
                finally:
                    signal.alarm(0)
                break
            elif action=='17':
                import tunnels
                tunnels.enroll(writable,console.password)
            elif action=='16':
                console.operator_help(router)
            elif action=='15':
                wan_maintain(actor)
                break
            elif action=='4':
                if console.yes('Power off this appliance'):
                    sys.exit(0)
            elif action=='5':
                run('nft','-n','list','table','inet','protect')
                input('Press Enter to return to the menu: ')
            elif action=='6' and input('Type RESET to clear routing: ')=='RESET':
                net.switch(None)
                net.persist()
            elif action=='7':
                console.enroll(writable)
                break
            elif action=='8' and input('Type REBOOT: ')=='REBOOT':
                run('reboot','-f')
            elif action=='14':
                if not net.live or not net.live.get('advanced',{}).get('dhcpWAN'):
                    print('Select DHCP in option 9 first.')
                elif console.yes('Retry the WAN DHCP lease now'):
                    try:
                        net.switch(net.live)
                        net.persist()
                        print('Private LAN remains available.' if net.wan_pending else 'WAN lease acquired.')
                    except (ValueError,OSError,subprocess.SubprocessError) as exc:
                        net.rollback()
                        print('WAN retry failed:',str(exc)[:240])
                input('Press Enter to return to the menu: ')
            elif action=='9':
                try:
                    console.setup(net,router)
                except (ValueError,OSError,subprocess.SubprocessError) as exc:
                    print('Network setup failed:',str(exc)[:240])
                    print('Check adapter assignment, subnet, gateway and upstream DHCP, then retry.')
                input('Press Enter to return to the menu: ')
    except TimeoutError:
        print('Console locked after inactivity.')
    except (OSError, EOFError, ValueError, subprocess.SubprocessError, struct.error) as exc:
        print('Session ended:',exc)
    finally:
        signal.alarm(0)
