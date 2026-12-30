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


def enroll(writable):
    print('Set the local admin password. Use 15 to 128 characters.')
    while True:
        value=password('New password: ')
        if not 15<=len(value)<=128 or len(value.strip())<15 or len(set(value))<5:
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


def login(writable):
    if not DB.exists():
        print('First boot | local administrator enrollment')
        enroll(writable)
    record=DB.read_bytes()
    if len(record)!=48:
        raise RuntimeError('Damaged admin record. Restore a trusted disk backup.')
    failures=0
    while True:
        name=input('pr0tect login: ')
        key=derive(password('Password: '),record[:16])
        if hmac.compare_digest(key,record[16:]) and name=='admin':
            return
        failures+=1
        print('Login failed.')
        time.sleep(min(30,2**min(5,failures)))


def menu(version,slot,net):
    print(f'''
  pr0tect OS    |    Build {version}    |    Slot {slot}    |    IPv4 lab
  Routing: {'active' if net.live else 'disabled'}    HTTPS: closed    Idle lock: 5 minutes''')
    if net.live:
        for role in ('wan','lan'):
            print(f"  {role.upper()}   {net.live[role]}   {net.live[role+'IP']}")
    print('''
   1  Interface addresses and MACs      6  Disable routing and clear policy
   2  Routing table                     7  Change admin password
   3  Open HTTPS management             8  Restart appliance
   4  Power off                         9  Configure WAN and LAN
   5  Firewall rules and counters       0  Log out
''')
    return input('Select option: ').strip()


def setup(net,router):
    nics=router.ports()
    for name,mac in nics.items():
        print(name,mac)
    if len(nics)<3:
        print('Provide a dedicated management NIC and two data interfaces.')
        return
    print('Reserve one unused NIC for management. This wizard replaces existing rules with default deny.')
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
