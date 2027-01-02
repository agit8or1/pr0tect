"""Installed ISO routed management regression using a real QEMU TAP and isolated namespaces."""
import argparse, contextlib, hashlib, http.client, json, os, pexpect, re, secrets, shutil, socket, ssl, subprocess, sys
from pathlib import Path
from urllib.parse import urlencode

ADDRESS = "10.254.100.2"
CLIENT = "10.254.101.2"
AUTHORITY = ADDRESS + ":8443"
SCRIPT = str(Path(__file__).resolve())

def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

def remote_client():
    config=json.load(sys.stdin)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname=False
    ctx.verify_mode=ssl.CERT_NONE
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_2
    def request(method,path,body=None,headers=None):
        with contextlib.closing(http.client.HTTPSConnection(ADDRESS,8443,context=ctx,timeout=15)) as c:
            c.connect()
            assert hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()==config["fingerprint"]
            assert c.sock.version()=="TLSv1.2"
            assert c.sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG)<=1200
            c.request(method,path,body,headers or {})
            r=c.getresponse()
            content=r.read()
            assert len(content)==int(r.getheader("Content-Length"))
            return r.status,dict(r.getheaders()),content.decode()
    status,_,page=request("GET","/")
    assert status==200 and "Sign in to management" in page
    csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
    status,h,_=request("POST","/login",urlencode(dict(username="admin",password=config["password"],csrf=csrf)),
                       {"Origin":"https://"+AUTHORITY,"Content-Type":"application/x-www-form-urlencoded"})
    assert status==303
    cookie=h["Set-Cookie"].split(";")[0]
    status,_,page=request("GET","/",headers={"Cookie":cookie})
    assert status==200 and "Development build 47" in page and len(page)>100000
    token=re.search(r"'X-Token':'([a-f0-9]{48})'",page)[1]
    status,_,body=request("POST","/api",json.dumps({"op":"state"}),
                         {"Cookie":cookie,"Origin":"https://"+AUTHORITY,"X-Token":token,"Content-Type":"application/json"})
    assert status==200 and json.loads(body)["address"]==ADDRESS+"/24"
    print("PASS routed TLS 1.2, certificate fingerprint, advertised MSS, complete login/dashboard/API over 1400-byte path",flush=True)

def installed(a):
    iso=a.iso.resolve()
    with iso.open("rb") as source:
        assert hashlib.file_digest(source,"sha256").hexdigest()==a.sha
    work=a.workdir.resolve();work.mkdir()
    disk=work/"fresh.raw"
    with disk.open("xb") as f:f.truncate(2*1024**3)
    suffix=secrets.token_hex(3)
    router="p0r-"+suffix;client="p0c-"+suffix
    bridge="p0b"+suffix;tap="p0t"+suffix;host="p0h"+suffix
    created=[]
    def ns(name,*args,**kwargs):
        return run("ip","netns","exec",name,*args,**kwargs)
    try:
        for name in (router,client):
            run("ip","netns","add",name);created.append(name)
            ns(name,"ip","link","set","lo","up")
        run("ip","link","add",bridge,"type","bridge")
        run("ip","tuntap","add","dev",tap,"mode","tap")
        run("ip","link","add",host,"type","veth","peer","name","p0r1","netns",router)
        run("ip","link","add","p0c1","netns",client,"type","veth","peer","name","p0r2","netns",router)
        for dev in (host,tap):
            run("ip","link","set",dev,"master",bridge)
            run("ip","link","set",dev,"up")
        run("ip","link","set",bridge,"up")
        for name,dev,addr in ((router,"p0r1","10.254.100.1/24"),(router,"p0r2","10.254.101.1/24"),(client,"p0c1",CLIENT+"/24")):
            ns(name,"ip","addr","add",addr,"dev",dev)
            ns(name,"ip","link","set",dev,"up")
        ns(router,"ip","link","set","p0r2","mtu","1400")
        ns(router,"sysctl","-qw","net.ipv4.ip_forward=1")
        ns(client,"ip","route","add","10.254.100.0/24","via","10.254.101.1")
        ns(router,"nft","-f","-",input=(
            "add table inet blackhole\n"
            "add chain inet blackhole output { type filter hook output priority 0; policy accept; }\n"
            "add rule inet blackhole output icmp type destination-unreachable icmp code 4 counter drop\n"),text=True)
        assert not ns(router,"ip","route","show","default",capture_output=True,text=True).stdout.strip()
        assert not ns(client,"ip","route","show","default",capture_output=True,text=True).stdout.strip()
        pw=secrets.token_urlsafe(24)
        opts=["-machine",("q35" if a.mode=="uefi" else "pc")+",accel=tcg","-cpu","max","-m","2048","-smp","2",
              "-display","none","-serial","stdio","-monitor","none","-drive",f"if=virtio,format=raw,file={disk}",
              "-no-reboot","-L","/usr/share/qemu","-netdev",f"tap,id=lan,ifname={tap},script=no,downscript=no",
              "-device","virtio-net-pci,netdev=lan,mac=52:54:00:41:00:01,romfile=",
              "-device","virtio-serial-pci","-chardev",f"socket,id=ga,path={work/'ga.sock'},server=on,wait=off",
              "-device","virtserialport,chardev=ga,name=org.qemu.guest_agent.0"]
        if a.mode=="uefi":
            shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd",work/"vars.fd")
            opts += ["-drive","if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                     "-drive",f"if=pflash,format=raw,file={work/'vars.fd'}"]
        for install in (True,False):
            (work/'ga.sock').unlink(missing_ok=True)
            with pexpect.spawn("qemu-system-x86_64",opts+(["-cdrom",str(iso),"-boot","d"] if install else []),
                               encoding="utf-8",codec_errors="replace",timeout=360) as v:
                def send(q,val):v.expect_exact(q);v.sendline(val)
                v.expect_exact("serial 115200");v.send("\x1b[B\r")
                if install:
                    v.expect_exact("QEMU Guest Agent channel detected")
                    send("Proceed with installation? [y/N]: ","y")
                    v.expect_exact("Installation verified")
                    send("Press Enter to power off","")
                    v.expect(pexpect.EOF,timeout=60)
                    continue
                v.expect_exact("build 47 | slot A | stable A")
                send("New password: ",pw);send("Confirm password: ",pw)
                send("pr0tect login: ","admin");send("Password: ",pw)
                send("Select option: ","9")
                v.expect_exact("Management / LAN");v.expect_exact(": ");v.sendline("1")
                v.expect_exact("Management IPv4");v.expect_exact(": ");v.sendline(ADDRESS+"/24")
                v.expect_exact("Management gateway");v.expect_exact(": ");v.sendline("10.254.100.1")
                v.expect_exact("all private LAN and VPN client networks")
                send("Save private management profile [y/N]: ","y")
                v.expect_exact("Management settings saved.");v.sendline("")
                send("Select option: ","3")
                v.expect(r"sha256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})")
                fp=v.match.group(1).replace(":","").lower()
                v.expect_exact("https://"+AUTHORITY+"/")
                ns(client,sys.executable,SCRIPT,"--client",input=json.dumps({"fingerprint":fp,"password":pw}),
                   text=True,timeout=90)
                print("PASS",a.mode,"actual installed optical media on isolated routed TAP topology; upstream PMTU feedback suppressed",flush=True)
    finally:
        for dev in (tap,host,bridge):
            subprocess.run(["ip","link","del",dev],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for name in reversed(created):
            subprocess.run(["ip","netns","del",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--client",action="store_true")
    parser.add_argument("--mode",choices=("bios","uefi"))
    parser.add_argument("--iso",type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--workdir",type=Path)
    a=parser.parse_args()
    if a.client:remote_client()
    else:installed(a)
