"""Local appliance operator authentication and numbered recovery menu."""
import copy
import hashlib
import ipaddress
import hmac
import os
from pathlib import Path
import secrets
import signal
import termios
import time

DB = Path('/boot/admin.bin')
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
    if os.isatty(1):
        print('\033[2J\033[H',end='')
    print(styled('  pr0tect OS','1;36')+f'   /   FIREWALL CONSOLE     Build {version}   Slot {slot}')
    print(styled('-'*74,'2;37') if os.isatty(1) else '-'*74)
    print(f'  {actor} ({role})   |   Session locks after {idle} minutes')
    if net.live:
        wan=net.live;mode='DHCP' if wan.get('advanced',{}).get('dhcpWAN') else 'Static'
        pending=getattr(net,'wan_pending',False)
        print(styled('  WAN','1;36')+f'  {wan["wan"]:<10} '+('Awaiting DHCP lease' if pending else f'{wan["wanIP"]:<20} {mode}'))
        print(styled('  LAN','1;36')+f'  {wan["lan"]:<10} {wan["lanIP"]:<20} Static')
        print(f'  Gateway: '+('Unavailable | Forwarding OFF' if pending else wan["gateway"]+' | Routing profile: active'))
    else:
        print(styled('  Setup required','1;33')+'   WAN and LAN unassigned; routing disabled.')
    print('  Web console: '+('https://'+wan['lanIP'].split('/')[0]+':8443 (start with 3)' if net.live else 'Configure LAN with 9'))
    print(styled('-'*74,'2;37') if os.isatty(1) else '-'*74)
    if role=='viewer':
        print('   0  Log out\n  11  View LAN dashboard')
        return input('Select option: ').strip()
    items=[
        (0,'Log out'),(1,'Interface status / MAC addresses'),(2,'Routing table'),
        (3,'Start private web management'),(4,'Power off'),
        (5,'Firewall rules / counters'),(6,'Disable routing / clear policy'),
        (7,'Change owner passphrase'),(8,'Restart'),
        (9,'Configure interfaces and IPv4'),(10,'Enroll admin authenticator'),
        (11,'Start read-only web management'),(12,'Promote staged standby'),
        (13,'Add named user with MFA'),(14,'Retry WAN DHCP')]
    for index,label in items:
        if actor!='admin' and index in (7,10,13):continue
        print(f'  {index:>2}  {label}')
    print(styled('  Start here: 9  Assign WAN/LAN  /  3  Open web console','1;36') if not net.live else '')
    return input('Select option: ').strip()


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
        role=next((label.upper() for label in ('wan','lan') if current and current[label]==name),'Unused')
        print(f'  {i:>2}  {name:<10}  {row["mac"]:<17}   {role:<10}   {row.get("state","unknown")}')
        print('      IPv4: '+(', '.join(row.get('ipv4') or []) or 'Not assigned'))
    print('  Adapter IDs match the WAN/LAN setup wizard.')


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
                mask=input('Subnet mask or prefix (e.g. 255.255.255.0 or 24): ').strip().lstrip('/')
                if not mask: return None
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
    lanip=ask_prefix('LAN IPv4 address or CIDR: ',private=True,exclude=ipaddress.IPv4Interface(wanip).network,default=existing.get('lanIP') if same_roles else None)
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
        print('Connect at least two distinct adapters for WAN and LAN.')
        return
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
