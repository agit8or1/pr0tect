"""Build 32 exact disk dual-NIC guided setup and reboot persistence."""
import argparse,hashlib,pexpect,secrets,shutil
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--disk',required=True,type=Path);p.add_argument('--sha',required=True);p.add_argument('--firmware-dir',required=True);p.add_argument('--workdir',required=True,type=Path);a=p.parse_args()
assert a.disk.is_file()
with a.disk.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==a.sha
a.workdir.mkdir();disk=a.workdir/'disposable.raw';shutil.copyfile(a.disk,disk)
with disk.open('r+b') as f:f.truncate(2*1024**3)
pw=secrets.token_urlsafe(24)
opts=['-machine','pc,accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-serial','stdio','-monitor','none','-drive',f'if=virtio,format=raw,file={disk}','-no-reboot','-L',a.firmware_dir,'-netdev','user,id=wan,restrict=on,net=10.0.2.0/24','-device','virtio-net-pci,netdev=wan,mac=52:54:00:00:00:01,romfile=','-netdev','user,id=lan,restrict=on,net=192.168.10.0/24,host=192.168.10.254','-device','e1000,netdev=lan,mac=52:54:00:00:00:02,romfile=']
for phase in ('static','persistence'):
    with pexpect.spawn('qemu-system-x86_64',opts,encoding='utf-8',codec_errors='replace',timeout=180) as v:
        v.logfile_read=open(a.workdir/(phase+'.log'),'w',buffering=1)
        v.expect_exact('serial 115200');v.send('\x1b[B\r')
        def send(q,val):v.expect_exact(q);v.sendline(val)
        v.expect_exact('build 32 | slot A | stable A')
        if phase=='static':
            send('New password: ',pw);send('Confirm password: ',pw)
        send('pr0tect login: ','admin');send('Password: ',pw)
        if phase!='persistence':
            send('Select option: ','9')
            v.expect_exact('WAN / upstream adapter');v.expect_exact(': ');v.sendline('52:54:00:00:00:01')
            v.expect_exact('LAN / private adapter');v.expect_exact(': ');v.sendline('52:54:00:00:00:02')
            v.expect('WAN mode \\[.[\\]]: ');v.sendline('1' if phase=='dhcp' else '2')
            if phase=='static':
                v.expect_exact('WAN IPv4 address or CIDR: ');v.sendline('10.0.2.20/24')
                v.expect_exact('WAN gateway: ');v.sendline('10.0.2.2')
            v.expect_exact('LAN IPv4 address or CIDR: ');v.sendline('192.168.10.1/24')
            send('Enable private LAN DHCP server? [y/N]: ','n')
            send('Apply this configuration for a 120-second trial [y/N]: ','y')
            v.expect_exact('Active WAN: '+('10.0.2.15/24' if phase=='dhcp' else '10.0.2.20/24'))
            v.expect_exact('Active LAN: 192.168.10.1/24')
            send('Keep this configuration before the trial expires [y/N]: ','y')
            v.expect_exact('Configuration saved.')
            v.sendline('')
            print('PASS',phase,'WAN + static LAN, both MAC-selected adapters, persisted settings',flush=True)
        else:
            v.expect_exact('10.0.2.20/24')
            v.expect_exact('192.168.10.1/24')
            print('PASS cold boot restores saved static WAN and LAN',flush=True)
        send('Select option: ','4')
        send('Press Enter to power off','')
        v.expect(pexpect.EOF)
