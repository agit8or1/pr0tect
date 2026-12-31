"""End-to-end default graphical keyboard path, isolated disposable BIOS VM."""
import hashlib,json,os,re,socket,subprocess as sp,time
from pathlib import Path
from PIL import Image
iso=Path('pr0tect-os-33.iso').resolve()
with iso.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()=='877068ae924eb247aa7bf4d0aba4fa4ecb90d412262f6907ebf1b0d016edf3f8'
work=Path('vga-bios').resolve();work.mkdir()
disk=work/'disposable.raw'
with disk.open('xb') as f:f.truncate(2*1024**3)
port=19691
def qmp(cmd,args=None):
    with socket.create_connection(('127.0.0.1',port),timeout=10) as sock:
        sock.settimeout(10);f=sock.makefile('rwb');f.readline()
        for req in [{'execute':'qmp_capabilities'},dict(execute=cmd,**({'arguments':args} if args else {}))]:
            f.write(json.dumps(req).encode()+b'\r\n');f.flush()
            while True:
                r=json.loads(f.readline())
                if 'return' in r:break
                if 'error' in r:raise RuntimeError(r)
        return r['return']
def capture(label):
    path=work/(label+'.ppm')
    qmp('screendump',{'filename':str(path)})
    img=Image.open(path);img.save(path.with_suffix('.png'))
    result=sp.run(['tesseract',str(path.with_suffix('.png')),'stdout'],capture_output=True,text=True).stdout
    return result.lower()
def wait_screen(label,check,seconds=300):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        if vm.poll() is not None:raise RuntimeError('VM exited '+str(vm.returncode))
        try:
            o=capture(label)
            if check(o):print('PASS screen',label,flush=True);print(o,flush=True);return o
        except (OSError,RuntimeError): pass
        time.sleep(5)
    raise RuntimeError('Screen timeout: '+label+' '+o)
def key(code):
    qmp('send-key',{'keys':[{'type':'qcode','data':code}],'hold-time':60});time.sleep(.16)
def enter(value=''):
    for c in value:key('spc' if c==' ' else c)
    key('ret')
args=['qemu-system-x86_64','-machine','pc,accel=tcg','-cpu','max','-m','2048','-smp','2','-display','none','-vga','std','-serial','file:'+str(work/'serial.log'),'-monitor','none','-qmp',f'tcp:127.0.0.1:{port},server=on,wait=off','-L','../fw','-no-reboot','-drive',f'if=virtio,format=raw,file={disk}','-netdev','user,id=lan,restrict=on','-device','virtio-net-pci,netdev=lan,mac=52:54:00:33:12:34,romfile=']
for install in (True,False):
    vm=sp.Popen(args+(['-cdrom',str(iso),'-boot','d'] if install else []),stdout=sp.DEVNULL,stderr=sp.PIPE)
    try:
        if install:
            # No boot menu key input: let the default local entry run.
            wait_screen('review',lambda o:'proceed with installation' in o and 'verified' in o)
            enter('y')
            wait_screen('complete',lambda o:'installation verified' in o and 'press enter' in o)
            enter();vm.wait(timeout=40)
            print('PASS default BIOS VGA optical install and verified readback',flush=True)
        else:
            wait_screen('enrollment',lambda o:'administrator' in o and 'new pass' in o)
            enter('labtestconsole2026')
            wait_screen('confirm',lambda o:'confirm pass' in o)
            enter('labtestconsole2026')
            wait_screen('login',lambda o:'pr0tect login' in o or 'protect login' in o)
            enter('admin')
            wait_screen('password',lambda o:'password:' in o)
            enter('labtestconsole2026')
            wait_screen('menu',lambda o:'select option' in o and 'guided network setup' in o)
            # Number selection must work from VGA keyboard; inspect hardware.
            enter('1')
            wait_screen('hardware',lambda o:'detected controllers' in o and 'press enter' in o)
            enter()
            wait_screen('menu-return',lambda o:'select option' in o and 'guided network setup' in o)
            # Default suggestion 9, one up = restart (8); do not execute.
            key('up')
            wait_screen('arrow-selection',lambda o:'select option' in o and 'restart' in o)
            key('esc');enter('9')
            wait_screen('management-wizard',lambda o:'private management' in o and 'management / lan' in o)
            enter('q')
            print('PASS default BIOS VGA enrollment, authentication, numeric menu and cancelled setup',flush=True)
    finally:
        if vm.poll() is None:vm.terminate();vm.wait(timeout=15)
