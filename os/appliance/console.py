"""Local appliance operator authentication and numbered recovery menu."""
import hashlib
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


def strong(value):
    return 15 <= len(value) <= 128 and len(value.strip()) >= 15 and len(set(value)) >= 5


def enroll(writable):
    print('Set the local admin password. Use 15 to 128 characters.')
    while True:
        value=password('New password: ')
        if not strong(value):
            print('Use a longer, varied passphrase.')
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


def menu(version,slot,net,actor='admin',role='admin',idle=5):
    if role=='viewer':
        print('Read-only operator',actor,' | 11  View LAN dashboard    0  Log out')
        return input('Select option: ').strip()
    print(f'''
  pr0tect OS    |    Build {version}    |    Slot {slot}    |    IPv4 lab
  Routing: {'active' if net.live else 'disabled'}    HTTPS: closed    Idle lock: {idle} min    User: {actor}''')
    if net.live:
        for role in ('wan','lan'):
            print(f"  {role.upper()}   {net.live[role]}   {net.live[role+'IP']}")
    print('''
   1  Interface addresses and MACs      6  Disable routing and clear policy
   2  Routing table                     7  Change owner password
   3  Open HTTPS management             8  Restart appliance
   4  Power off                         9  Configure WAN and LAN
   5  Firewall rules and counters       0  Log out
  10  Enroll admin TOTP               11  Open read-only HTTPS
  12  Promote staged standby
''')
    if actor=='admin':
        print('  13  Add user with authenticator')
    return input('Select option: ').strip()


def setup(net,router):
    nics=router.ports()
    for name,mac in nics.items():
        print(name,mac)
    if len(nics)<2:
        print('Provide WAN and LAN interfaces.')
        return
    print('Management can share LAN or use a separate NIC or VLAN. This wizard replaces existing rules with default deny.')
    wan=input('WAN device: ')
    lan=input('LAN device: ')
    c=dict(wan=wan,lan=lan,wanIP=input('WAN IPv4/prefix: '),gateway=input('WAN gateway: '),
           lanIP=input('LAN IPv4/prefix: '),nat=True,rules=[],forwards=[],
           macs={k:nics.get(k) for k in (wan,lan)})
    router.validate(c,nics)
    router.nft(c,None,True)
    print('No client traffic is permitted until you add rules in the dashboard.')
    if input('Type APPLY to trial: ')!='APPLY':
        return
    try:
        net.switch(c)
        signal.alarm(120)
        if input('Type KEEP within 120 seconds to commit: ')=='KEEP':
            net.persist()
        else:
            net.rollback()
    except Exception:
        net.rollback()
        raise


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
