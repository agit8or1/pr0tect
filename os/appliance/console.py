"""Local appliance operator authentication and numbered recovery menu."""
import copy
import hashlib
import ipaddress
import json
import hmac
import os
from pathlib import Path
import secrets
import signal
import termios
import time

DB = Path('/boot/admin.bin')
MGMT = Path('/boot/management.json')
# Fixed format: 16 byte salt followed by a 32 byte password verifier.


def password(prompt):
    old = termios.tcgetattr(0)
    new = termios.tcgetattr(0)
    new[3] &= ~(termios.ECHO | termios.ECHONL)
    try:
        termios.tcsetattr(0,termios.TCSANOW,new)
        return input(prompt)
    finally:
        termios.tcsetattr(0,termios.TCSANOW,old)
        print()


def derive(value, salt):
    return hashlib.pbkdf2_hmac('sha256',value.encode(),salt,600000)


def password_error(value):
    if not 15 <= len(value) <= 128:
        return 'Use 15–128 characters; spaces and ordinary passphrases are allowed.'
    if not value.strip():
        return 'A password cannot be blank.'
    lower=value.lower()
    if any(lower==lower[:n]*(len(lower)//n) for n in range(1,5) if len(lower)%n==0):
        return 'Avoid a repeated character or short repeated pattern.'
    return None


def strong(value):
    return password_error(value) is None


def enroll(writable):
    section('LOCAL ADMINISTRATOR  /  Create your passphrase')
    print('Use 15–128 characters. Spaces are allowed; no uppercase, digit or symbol rule.')
    print('Your typing is hidden for privacy. Enter the same passphrase twice.')
    while True:
        value=password('New password: ')
        if error:=password_error(value):
            print(error)
            continue
        if value!=password('Confirm password: '):
            print('Entries differ. Try again.')
            continue
        salt=secrets.token_bytes(16)
        record=salt+derive(value,salt)
        with writable():
            temp=DB.with_suffix('.new')
            temp.write_bytes(record)
            os.sync()
            temp.replace(DB)
            os.sync()
        print('Password saved.')
        return


def login(writable, alerts=None, threshold=3, owner_only=False):
    import operators
    if not DB.exists():
        print('First boot | local administrator enrollment')
        enroll(writable)
    record=DB.read_bytes()
    if len(record)!=48:
        raise RuntimeError('Damaged admin record. Restore a trusted disk backup.')
    failures=0
    while True:
        name=input('pr0tect login: ')
        word=password('Password: ')
        role=None
        if name=='admin' or owner_only:
            if (hmac.compare_digest(derive(word,record[:16]),record[16:])
                    and name=='admin' and factor(writable)):
                role='admin'
        else:
            role=operators.verify(name,word,writable)
        if role:
            if alerts:
                alerts.event(name+' signed in')
            return name,role
        failures+=1
        if alerts and failures==threshold:
            alerts.event(f'{failures} consecutive console sign-in failures','warning')
        print('Login failed.')
        time.sleep(min(30,2**min(5,failures)))


def styled(value,code='1;36'):
    return f'\033[{code}m{value}\033[0m' if os.isatty(1) else value


def section(label):
    print('\n'+styled(label))
    print(styled('-'*68,'2;37') if os.isatty(1) else '-'*68)


def menu(version,slot,net,actor='admin',role='admin',idle=5):
    import router
    if os.isatty(1):
        print('\033[2J\033[H',end='')
    nics=router.ports()
    record=management_profile(router)
    print(styled('  PR0TECT','1;36')+'   |   Firewall appliance'+f'                 Build {version} / {slot}')
    print(styled('  '+'='*72,'2;37'))
    print(f'  {actor}  /  {role}         {len(nics)} network adapter(s) detected')
    if net.live:
        c=net.live
        print('  WAN  '+c['wan']+'   '+('DHCP pending; routing OFF' if getattr(net,'wan_pending',False) else c['wanIP']))
        print('  LAN  '+c['lan']+'   '+c['lanIP'])
        print('  Web  https://'+c['lanIP'].split('/')[0]+':8443  [3 to open]')
    elif record:
        print(styled('  MANAGEMENT ONLY','1;32')+'   Routing OFF')
        print('  LAN  '+record['nic']+'   '+record['address'])
        print('  Web  https://'+record['address'].split('/')[0]+':8443  [3 to open]')
        if record.get('gateway'):
            automatic=list(map(str,router.private_management_sources(router.address(record['address']))))
            scope='all private LAN / VPN networks' if record['sources']==automatic else ', '.join(record['sources'])
            print('  Remote management via '+record['gateway']+' / '+scope)
    else:
        print(styled('  SETUP REQUIRED','1;33')+'   Routing OFF')
        print('  '+('One adapter: use private management; add a second for WAN/LAN.' if len(nics)==1 else 'Select 9 for guided setup.' if nics else 'No usable adapters. Select 1 for hardware diagnosis.'))
    print(styled('  '+'-'*72,'2;37'))
    if role=='viewer':
        print('   0  Log out                  11  View LAN dashboard')
        print('  16  Setup & troubleshooting')
        return input('Select option: ').strip()
    items=[(0,'Log out'),(1,'Hardware & interfaces'),(2,'Routes'),
           (3,'Open web manager'),(4,'Power off'),(5,'Firewall status'),
           (6,'Disable routing'),(7,'Change password'),(8,'Restart'),
           (9,'Guided network setup'),(10,'Enable admin MFA'),
           (11,'Read-only web access'),(12,'Promote standby'),
           (13,'Add operator'),(14,'Retry WAN DHCP'),(15,'Temporary WAN web access'),(16,'Setup & troubleshooting'),(17,'VPN credentials')]
    items=[(i,t) for i,t in items if actor=='admin' or i not in (7,10,13,15,17)]
    for offset in range(0,len(items),2):
        cells=[]
        for i,title in items[offset:offset+2]:
            label=f'{i:>2}  {title:<26}'
            cells.append(styled(label,'1;36') if i in (3,9) else label)
        print('  '+'   '.join(cells))
    print(styled('  '+'-'*72,'2;37'))
    print('  '+('Next: 9 Guided setup   |   1 Hardware' if not net.live and not record else 'Use 3 for web management.')+f'  |  Lock {idle} min')
    return input('Select option: ').strip()


def management_profile(router):
    if not MGMT.exists(): return None
    try:
        c=json.loads(MGMT.read_text())
        if set(c) not in ({'nic','mac','address'},{'nic','mac','address','gateway','sources'}) or router.ports().get(c['nic'])!=c['mac']:
            return None
        address=router.address(c['address'])
        if not any(address.network.subnet_of(p) for p in router.PRIVATE): return None
        router.management_route(address,c.get('gateway',''),c.get('sources',[]))
        return c
    except (ValueError, TypeError, KeyError, OSError):
        return None


def setup_management(net,router):
    nics=router.ports()
    if not nics:
        print('No usable NICs. Select hardware inventory (1); check VM adapters and drivers.')
        return False
    if net.live:
        raise ValueError('Use the configured LAN or clear routing before management-only setup.')
    section('PRIVATE MANAGEMENT / No WAN or forwarding')
    print('Connect the selected adapter to a trusted private network, not the Internet.')
    saved=management_profile(router) or {}
    nic=choose_nic(nics,'Management / LAN',default=saved.get('nic') or (next(iter(nics)) if len(nics)==1 else None))
    if not nic:return False
    address=ask_prefix('Management IPv4 (CIDR or address): ',private=True,default=saved.get('address','192.168.10.1/24'))
    if not address:return False
    print('  Directly connected clients work without a gateway. For routed/VPN clients, set a gateway.')
    iface=router.address(address)
    previous_gateway=saved.get('gateway','')
    while True:
        prompt=('Management gateway ['+previous_gateway+'] (Enter = keep, - = local only, q = cancel): '
                if previous_gateway else 'Management gateway (Enter = local only, q = cancel): ')
        value=input(prompt).strip()
        if value.lower()=='q': return False
        gateway='' if value=='-' else value or previous_gateway
        sources=list(map(str,router.private_management_sources(iface))) if gateway else []
        try:
            g,remote=router.management_route(iface,gateway,sources)
            break
        except ValueError as e: print('Invalid management route:',e)
    print(f'  {nic}  {nics[nic]}  {address}')
    if g:
        print('  Gateway '+str(g)+' | all private LAN and VPN client networks')
        print('  HTTPS and diagnostic ping only on this management adapter while option 3 is open.')
        print('  Public source addresses are not included. Sign-in and existing MFA remain required for HTTPS.')
        if saved.get('sources') and saved['sources']!=list(map(str,remote)):
            print('  Saving replaces the previously restricted remote source list.')
    else:
        print('  Local subnet only. For routed clients, set the management gateway in this wizard.')
    print('  DHCP server, WAN access and IP forwarding remain disabled.')
    if not yes('Save private management profile'): return False
    with net.writable():
        temp=MGMT.with_suffix('.new')
        temp.write_text(json.dumps(dict(nic=nic,mac=nics[nic],address=address,gateway=str(g or ''),sources=list(map(str,remote)))))
        os.sync()
        temp.replace(MGMT)
        os.sync()
    print('Management settings saved. Select 3 to open HTTPS using the administrator password.')
    return True

def yes(prompt):
    return input(prompt+' [y/N]: ').strip().lower() in ('y','yes')


def adapter_order(nics):
    return sorted(nics,key=lambda name:(name.rstrip('0123456789'),int(name[len(name.rstrip('0123456789')):] or 0)))


def interface_status(inventory,current=None):
    section('INTERFACES  /  Detected network adapters')
    rows={row['name']:row for row in inventory}
    print('  ID  Device      MAC address         Role         Link / IPv4')
    for i,name in enumerate(adapter_order(rows),1):
        row=rows[name]
        role=next((label.upper() for label in ('wan','lan') if current and current.get(label)==name),'Unused')
        print(f'  {i:>2}  {name:<10}  {row["mac"]:<17}   {role:<10}   {row.get("linkStatus",row.get("state","unknown"))}')
        print('      IPv4: '+(', '.join(row.get('ipv4') or []) or 'Not assigned')+'  |  Driver: '+(row.get('driver') or 'Unknown'))
    print('  Adapter IDs match the WAN/LAN setup wizard.')
    print('  Admin down = not configured; no carrier = cable or virtual link unavailable.')


def hardware_status(router):
    h=router.hardware_inventory()
    section('HARDWARE / Detected controllers')
    print(f"  {h['platform']['platform']} | {h['cpu']} vCPU | {h['memory']}")
    for c in h['controllers']:
        print(f"  PCI {c['pci']}  {c['vendor']}:{c['device']}  "+(c['driver'] or 'NO DRIVER')+"  "+(', '.join(c['interfaces']) or 'NO NETWORK INTERFACE'))
    for d in h['disks']:
        print(f"  Disk {d['name']}  {d['model'] or 'Storage'}  {(d['bytes'] or 0)//(1024**3)} GiB")



def choose_nic(nics,prompt,exclude=None,default=None):
    names=adapter_order(nics)
    for i,name in enumerate(names,1):
        print(f'  {i:>2}.  {name:<10} {nics[name]}'+('  [already assigned to WAN]' if name==exclude else ''))
    while True:
        value=input(prompt+(' ['+default+']' if default and default!=exclude else '')+' (ID, device, MAC; q to cancel): ').strip()
        if value.lower()=='q':return None
        if not value:
            if default in names and default!=exclude:return default
            return None
        selected=value if value in names else None
        if value.isascii() and value.isdecimal() and len(value)<4 and 1<=int(value)<=len(names):
            selected=names[int(value)-1]
        matches=[name for name in names if nics[name].lower()==value.lower()]
        if len(matches)==1:selected=matches[0]
        if selected is not None and selected!=exclude:return selected
        print('Choose a displayed, unassigned adapter. IDs do not change between WAN and LAN.')


def ask_prefix(prompt,private=False,exclude=None,default=None):
    """Accept CIDR or an address followed by a prefix/dotted mask; retry typos."""
    private_ranges=[ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    while True:
        value=input(prompt+('['+default+'] ' if default else '')).strip() or default
        if not value or value.lower()=='q': return None
        try:
            if '/' not in value:
                ipaddress.IPv4Address(value)
                mask=input('Subnet mask or prefix [24] (q to cancel): ').strip().lstrip('/') or '24'
                if mask.lower()=='q': return None
                value+='/'+mask
            iface=ipaddress.IPv4Interface(value)
            if not 1<=iface.network.prefixlen<=30 or iface.ip in (iface.network.network_address,iface.network.broadcast_address) or iface.ip.is_loopback or iface.ip.is_multicast or iface.ip.is_reserved or iface.ip.is_unspecified:
                raise ValueError('Use a usable unicast host address and prefix 1–30.')
            if private and not any(iface.network.subnet_of(network) for network in private_ranges):
                raise ValueError('Use an RFC1918 private subnet for LAN or management.')
            if exclude and iface.network.overlaps(exclude):
                raise ValueError('LAN and WAN subnets must not overlap.')
            return str(iface)
        except ValueError as error: print('Invalid address:',error)


def ask_host(prompt,network=None,exclude=(),default=None):
    while True:
        text=input(prompt+('['+default+'] ' if default else '')).strip() or default
        if not text or text.lower()=='q': return None
        try:
            host=ipaddress.IPv4Address(text)
            if network and (host not in network or host in (network.network_address,network.broadcast_address)) or host in exclude or host.is_unspecified or host.is_multicast or host.is_loopback:
                raise ValueError('Choose a usable host in the requested subnet.')
            return str(host)
        except ValueError as error: print('Invalid host:',error)


def collect_network(nics,existing=None):
    existing=existing or {}
    section('NETWORK SETUP  /  1 of 4    Assign adapters')
    wan=choose_nic(nics,'WAN / upstream adapter',default=existing.get('wan'))
    if wan is None: return None
    lan=choose_nic(nics,'LAN / private adapter',wan,existing.get('lan'))
    if lan is None: return None
    same_roles=bool(existing) and (wan,lan)==(existing['wan'],existing['lan'])
    if existing and not same_roles:
        print('Changing adapter roles requires a new default-deny policy. Existing rules will be replaced.')
        if not yes('Continue with new adapter roles'):
            return None
    section('NETWORK SETUP  /  2 of 4    WAN addressing')
    print('  1. DHCP (obtain address and gateway from upstream)\n  2. Static IPv4 (enter address, prefix and gateway)')
    default_mode='2' if same_roles and not existing.get('advanced',{}).get('dhcpWAN') else '1'
    while True:
        mode=input(f'WAN mode [{default_mode}]: ').strip() or default_mode
        if mode in ('1','2'): break
        print('Choose 1 for DHCP or 2 for static IPv4.')
    # The normal router preview uses this documentation-only placeholder for DHCP.
    # Router.switch replaces it with a validated lease before routing.
    if mode=='1': wanip,gateway='192.0.2.2/30','192.0.2.1'
    else:
        wanip=ask_prefix('WAN IPv4 address or CIDR: ',default=existing.get('wanIP') if same_roles and not existing.get('advanced',{}).get('dhcpWAN') else None)
        if wanip is None: return None
        wan_network=ipaddress.IPv4Interface(wanip)
        gateway=ask_host('WAN gateway: ',wan_network.network,(wan_network.ip,),existing.get('gateway') if same_roles and not existing.get('advanced',{}).get('dhcpWAN') else None)
        if gateway is None: return None
    section('NETWORK SETUP  /  3 of 4    LAN and DHCP')
    print('Use a fixed private router address (e.g. 192.168.10.1/24).')
    lanip=ask_prefix('LAN IPv4 address or CIDR: ',private=True,exclude=ipaddress.IPv4Interface(wanip).network,default=existing.get('lanIP') if same_roles else '192.168.10.1/24')
    if lanip is None: return None
    c=copy.deepcopy(existing) if same_roles else dict(nat=True,rules=[],forwards=[],macs={},advanced={})
    c.update(wan=wan,lan=lan,wanIP=wanip,gateway=gateway,lanIP=lanip)
    c['macs'].update({wan:nics[wan],lan:nics[lan]})
    c.setdefault('advanced',{})['dhcpWAN']=mode=='1'
    existing_dhcp=c.pop('dhcp',None)
    print('Enable LAN DHCP only if no other server is present on this isolated segment.')
    if existing_dhcp:
        enable=input('LAN DHCP is already enabled. Keep or edit it? [Y/n]: ').strip().lower() in ('','y','yes')
    else:
        enable=yes('Enable private LAN DHCP server?')
    if enable:
        address=ipaddress.IPv4Interface(lanip)
        while True:
            start=ask_host('First client IPv4: ',address.network,(address.ip,),existing_dhcp['start'] if existing_dhcp else None)
            if start is None: return None
            end=ask_host('Last client IPv4: ',address.network,(address.ip,),existing_dhcp['end'] if existing_dhcp else None)
            if end is None: return None
            lo,hi=map(ipaddress.IPv4Address,(start,end))
            if 0<=int(hi)-int(lo)<512 and not lo<=address.ip<=hi: break
            print('Use an ordered range of up to 512 addresses, excluding LAN router.')
        c['dhcp']={'start':start,'end':end,'minutes':existing_dhcp['minutes'] if existing_dhcp else 720,'reservations':existing_dhcp['reservations'] if existing_dhcp else []}
        while True:
            old_dns=', '.join(c.get('dns',[]))
            dns=input('Trusted upstream DNS server IP(s), comma separated: '+('['+old_dns+'] ' if old_dns else '')).strip() or old_dns
            if not dns: return None
            try:
                servers=[ipaddress.IPv4Address(x.strip()) for x in dns.split(',')]
                if not 1<=len(servers)<=3 or len(set(servers))!=len(servers) or any(a.is_unspecified or a.is_loopback or a.is_multicast or a.is_link_local or a.is_reserved or a in address.network for a in servers): raise ValueError
                c['dns']=list(map(str,servers));break
            except ValueError: print('Enter one to three distinct valid upstream IPv4 addresses outside LAN.')
    section('NETWORK SETUP  /  4 of 4    Review and confirm')
    print('No network changes have been applied.')
    print(f'  WAN: {wan} ({nics[wan]}) | '+('DHCP' if mode=='1' else f'Static {wanip} via {gateway}'))
    print(f'  LAN: {lan} ({nics[lan]}) | Static {lanip}')
    print('  LAN DHCP: '+('Enabled' if 'dhcp' in c else 'Disabled'))
    print('  Existing firewall rules retained.' if same_roles else '  New policy: default deny until rules are added.')
    print('  If DHCP is unavailable, basic setup retains the private LAN without WAN forwarding.')
    return c


def setup(net,router):
    nics=router.ports()
    if len(nics)<2:
        print('Routing requires two physical adapters. Configure private management instead.')
        return setup_management(net,router)
    c=collect_network(nics,net.live)
    if c is None: print('Setup cancelled.');return
    router.validate(c,nics)
    router.nft(c,None,True)
    if not yes('Apply this configuration for a 120-second trial'):
        print('Setup cancelled. No configuration applied.');return
    try:
        net.switch(c)
        signal.alarm(120)
        live=net.live or {}
        if getattr(net,'wan_pending',False):
            print('  WAN pending: no valid DHCP lease. Routing OFF; retry with option 14.')
        else:
            print(f'  Active WAN: {live.get("wanIP","Unavailable")}  gateway: {live.get("gateway","Unavailable")}')
        print('  Active LAN: '+live.get('lanIP','Unavailable'))
        print('  LAN management can be opened from option 3 after confirming.')
        if yes('Keep this configuration before the trial expires'):
            net.persist();print('Configuration saved.')
        else:
            net.rollback();print('Previous configuration restored.')
    except Exception:
        net.rollback()
        raise
    finally:
        signal.alarm(0)


def otp(seed,step):
    digest=hmac.digest(seed,step.to_bytes(8,'big'),'sha1')
    offset=digest[-1]&15
    return f'{(int.from_bytes(digest[offset:offset+4],"big")&0x7fffffff)%1000000:06d}'


def factor(writable,enroll=False):
    import base64
    path=DB.with_suffix('.otp')
    if enroll:
        if path.exists():
            raise ValueError('MFA already enrolled')
        seed=secrets.token_bytes(20)
        print('Store this TOTP seed securely. SHA1, six digits, 30 seconds.')
        print(base64.b32encode(seed).decode())
        last=0
    elif path.exists():
        data=path.read_bytes()
        if len(data)!=28:
            raise ValueError('Invalid MFA record')
        seed,last=data[:20],int.from_bytes(data[20:],'big')
    else:
        return True
    code=password('Authenticator code: ')
    step=int(time.time())//30
    if step<=last or not hmac.compare_digest(otp(seed,step).encode(),code.encode()):
        return False
    with writable():
        tmp=path.with_suffix('.next')
        tmp.write_bytes(seed+step.to_bytes(8,'big'))
        os.sync()
        tmp.replace(path)
    return True


def operator_help(router):
    topics=[
        ('Get online with one NIC',[
            'Select 1 and match the MAC address to the trusted bridge or switch port.',
            'Select 9. Pick the adapter by ID and enter a free private IP/prefix.',
            'For same-subnet clients leave gateway blank. Otherwise see VPN help.',
            'Save, then select 3. Leave the session open while using the browser.',
            'One NIC is enough for management. Routing requires two distinct NICs.']),
        ('Reach HTTPS over a VPN',[
            'In single-NIC mode use 9. Enter the gateway on the appliance subnet.',
            'Private LAN and VPN client networks are included automatically.',
            'If VPN translates addresses, check the source seen by the appliance; public sources are excluded.',
            'Confirm the VPN allows TCP 8443. Open option 3 and use its HTTPS URL.',
            'Compare the SHA-256 fingerprint before entering credentials on the web sign-in page.',
            'With MFA use the session token shown after local authentication.']),
        ('Set up WAN and LAN',[
            'Use 1 to match MACs. Connect WAN upstream and LAN to an isolated link.',
            'Select 9. Pick different NICs, then DHCP or static WAN with a gateway.',
            'Use a distinct private LAN subnet. Avoid a second DHCP server.',
            'Check both addresses before keeping the trial. Use 14 to retry DHCP.',
            'Select 3 for LAN administration. Review rules before passing traffic.']),
        ('Troubleshoot access',[
            'Admin down means unconfigured. No carrier means check the cable or VM.',
            'Check bridge, VLAN and MAC, then verify prefix and return route.',
            'Timeout: check the IP, source scope, routes and TCP 8443 upstream.',
            'Select 3 before testing ping or HTTPS; try a directly connected client first.',
            'An expired session closes HTTPS. Reopen with 3 and verify fingerprint.',
            'Use 2 for routes and 5 for policy counters outside the web session.']),
        ('Temporary WAN access',[
            'Owner only: option 15 opens HTTPS to one source for up to 60 minutes.',
            'An unconfigured adapter requests DHCP. Existing WAN uses its address.',
            'Enter the exact client IPv4 seen by WAN. Sign out to close early.',
            'Use private management for network changes and upgrade uploads.']),
        ('Recovery and updates',[
            'Back up settings from Management before changes. Keep console access.',
            'An unconfirmed network trial rolls back after 120 seconds.',
            'Upload a compatible signed .p0u via private HTTPS. Check the trial boot.',
            'Type KEEP only after verification. Recovery boots the stable slot.',
            'Never use the installer as an in-place update. It erases its target.'])]
    while True:
        section('OFFLINE HELP')
        for i,(name,_) in enumerate(topics,1): print(f'  {i}  {name}')
        choice=input('Topic number or Enter to return: ').strip()
        if choice in ('','q','0'):return
        if choice not in [str(i) for i in range(1,len(topics)+1)]:continue
        title,lines=topics[int(choice)-1]
        section(title)
        for line in lines:print('  '+line)
        if choice in ('1','2','4'):
            profile=management_profile(router)
            if profile:
                print('  Saved profile:',profile['nic'],profile['address'])
                print('  Gateway:',profile.get('gateway') or 'local clients only')
                for source in profile.get('sources',[]):print('  Trusted remote:',source)
        input('Press Enter for help topics: ')
