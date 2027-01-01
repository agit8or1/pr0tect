"""Isolated three-netns management HTTPS PMTU regression; never uses host networks."""
import argparse
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

import router
import ui

ADDRESS = "10.254.100.2"
CLIENT = "10.254.101.2"
PORT = 8443
AUTHORITY = f"{ADDRESS}:{PORT}"
PASSWORD = "synthetic fixture password for PMTU lab"
PAGE = "<h1>Private dashboard</h1>" + "x" * 160000
SCRIPT = str(Path(__file__).resolve())


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def serve(folder, mode):
    folder = Path(folder)
    ctx = ui.management_tls_context(folder / "cert.pem", folder / "key.pem")
    salt = secrets.token_bytes(16)
    verifier = salt + hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 600000)

    class Server(http.server.HTTPServer):
        failures = 0
        completed = False

        def server_bind(self):
            if mode == "fixed":
                ui.bind_management(self.socket, self.server_address)
            else:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.socket.bind(self.server_address)

        def get_request(self):
            return ui.accept_management_tls(self.socket, ctx, lambda reason: None)

    handler = ui.make_handler(AUTHORITY, PAGE, secrets.token_hex(24), None, "admin",
                              None, time.monotonic() + 90, verifier)
    with Server((ADDRESS, PORT), handler) as server:
        print("READY", flush=True)
        server.serve_forever()


def client(folder):
    context = ssl.create_default_context(cafile=str(Path(folder) / "cert.pem"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2

    def request(method, path, body=None, headers=None):
        conn = http.client.HTTPSConnection(ADDRESS, PORT, timeout=12, context=context)
        try:
            conn.request(method, path, body, headers or {})
            result = conn.getresponse()
            payload = result.read()
            assert len(payload) == int(result.getheader("Content-Length"))
            return result.status, dict(result.getheaders()), payload.decode()
        finally:
            conn.close()

    status, _, page = request("GET", "/")
    assert status == 200 and "Sign in to management" in page
    csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
    status, headers, _ = request("POST", "/login",
                                 urlencode(dict(username="admin", password=PASSWORD, csrf=csrf)),
                                 {"Origin": "https://" + AUTHORITY,
                                  "Content-Type": "application/x-www-form-urlencoded"})
    assert status == 303
    cookie = headers["Set-Cookie"].split(";")[0]
    status, _, page = request("GET", "/", headers={"Cookie": cookie})
    assert status == 200 and page == PAGE
    print("PASS entire login page, authenticated 160 KiB dashboard and exact body lengths", flush=True)


def lab_case(folder, mode):
    names = {k: "p0mtu-" + k + "-" + secrets.token_hex(3) for k in ("s", "r", "c")}
    created = []
    proc = None

    def ns(k, *args, **kwargs):
        return run("ip", "netns", "exec", names[k], *args, **kwargs)

    try:
        for k, name in names.items():
            run("ip", "netns", "add", name)
            created.append(name)
            ns(k, "ip", "link", "set", "lo", "up")
        # The intermediate router sees a 1400-byte egress link, while both
        # endpoints have 1500-byte interfaces and advertise full-size MSS.
        run("ip", "link", "add", "p0ms", "netns", names["s"], "type", "veth",
            "peer", "name", "p0mr1", "netns", names["r"])
        run("ip", "link", "add", "p0mc", "netns", names["c"], "type", "veth",
            "peer", "name", "p0mr2", "netns", names["r"])
        for k, dev, address in (("s","p0ms",ADDRESS+"/24"),("r","p0mr1","10.254.100.1/24"),
                                ("c","p0mc",CLIENT+"/24"),("r","p0mr2","10.254.101.1/24")):
            ns(k, "ip", "addr", "add", address, "dev", dev)
            ns(k, "ip", "link", "set", dev, "up")
        ns("r", "ip", "link", "set", "p0mr2", "mtu", "1400")
        ns("r", "sysctl", "-qw", "net.ipv4.ip_forward=1")
        ns("s", "sysctl", "-qw", "net.ipv4.tcp_mtu_probing=0")
        ns("s", "ip", "route", "add", "10.254.101.0/24", "via", "10.254.100.1")
        ns("c", "ip", "route", "add", "10.254.100.0/24", "via", "10.254.101.1")
        policy = router.policy(None, ("p0ms", ipaddress.IPv4Interface(ADDRESS+"/24"),
                                      (ipaddress.IPv4Network(CLIENT+"/32"),)))
        ns("s", "nft", "-f", "-", input=policy, text=True)
        if mode != "feedback":
            ns("r", "nft", "-f", "-", input=(
                "add table inet blackhole\n"
                "add chain inet blackhole output { type filter hook output priority 0; policy accept; }\n"
                "add rule inet blackhole output icmp type destination-unreachable icmp code 4 counter drop\n"), text=True)
        proc = subprocess.Popen(["ip","netns","exec",names["s"],sys.executable,SCRIPT,
                                 "--serve",str(folder),"--mode",mode], stdout=subprocess.PIPE,
                                text=True)
        assert select.select([proc.stdout], [], [], 10)[0] and proc.stdout.readline().strip() == "READY"
        if mode == "baseline":
            output = folder / "baseline.body"
            resp = subprocess.run(["ip","netns","exec",names["c"],"curl","--silent","--show-error",
                                   "--noproxy","*","--tlsv1.2","--tls-max","1.2","--max-time","6",
                                   "--cacert",str(folder/"cert.pem"),"--output",str(output),
                                   "https://"+AUTHORITY+"/"], capture_output=True)
            assert resp.returncode == 28, ("expected blackhole timeout",resp.returncode,resp.stderr)
            rules = json.loads(ns("r","nft","-j","list","table","inet","blackhole",
                                  capture_output=True,text=True).stdout)
            counters = [e["counter"]["packets"] for x in rules["nftables"] if "rule" in x
                        for e in x["rule"]["expr"] if "counter" in e]
            assert sum(counters) > 0, "no actual fragmentation-needed blackhole reproduced"
            print("PASS unmitigated 1400-byte routed path reproduces timeout with dropped PMTU feedback", flush=True)
        else:
            ns("c",sys.executable,SCRIPT,"--client",str(folder),timeout=40)
            if mode == "feedback":
                rules = json.loads(ns("s","nft","-j","list","chain","inet","protect","input",
                                      capture_output=True,text=True).stdout)
                ptb = [x["rule"] for x in rules["nftables"] if "rule" in x
                       and any("icmp" in str(e) and "code" in str(e) for e in x["rule"]["expr"])]
                assert any(e["counter"]["packets"]>0 for x in ptb for e in x["expr"] if "counter" in e), "related PMTU feedback not observed"
                print("PASS scoped related PMTU feedback restores complete HTTPS without MSS cap", flush=True)
            else:
                print("PASS MSS cap restores full HTTPS even when upstream drops PMTU feedback", flush=True)
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for name in reversed(created):
            subprocess.run(["ip","netns","delete",name],check=False)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--serve")
    parser.add_argument("--client")
    parser.add_argument("--mode",choices=("baseline","feedback","fixed"))
    args=parser.parse_args()
    if args.serve:
        serve(args.serve,args.mode)
    elif args.client:
        client(args.client)
    else:
        assert os.geteuid() == 0, "requires isolated namespace lab privileges"
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            run("openssl","req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
                "-noenc","-days","1","-subj","/CN=synthetic-pmtu",
                "-addext","subjectAltName=IP:"+ADDRESS,
                "-keyout",str(folder/"key.pem"),"-out",str(folder/"cert.pem"),
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for mode in ("baseline","feedback","fixed"):
                lab_case(folder,mode)


if __name__=="__main__":
    main()
