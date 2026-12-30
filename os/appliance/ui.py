"""Single session TLS update receiver. Runs as uid 65534."""
import base64
import ctypes
import hmac
import http.server
import os
import secrets
import socket
import ssl
import time

LIMIT = 96 * 1024 * 1024


def serve(ip, version, slot, password, channel):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain('/run/cert', '/run/key')
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("Cannot set no_new_privs")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    token = secrets.token_hex(24)
    auth = b'Basic ' + base64.b64encode(('admin:' + password).encode())
    deadline = time.monotonic() + 600

    class Server(http.server.HTTPServer):
        failures = 0
        completed = False

        def server_bind(self):
            socket.socket.bind(self.socket, self.server_address)

        def get_request(self):
            sock, addr = self.socket.accept()
            sock.settimeout(8)
            return tls.wrap_socket(sock, server_side=True), addr

        def handle_error(self, *args):
            self.failures += 1

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = 'pr0tect'
        sys_version = ''

        def log_message(self, *args):
            pass

        def reply(self, code, data):
            self.send_response(code)
            if code == 401:
                self.send_header('WWW-Authenticate', 'Basic realm="pr0tect maintenance"')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'nonce-" + token + "'; connect-src 'self'; frame-ancestors 'none'")
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(data.encode())

        def valid(self):
            if self.headers.get('Host') != ip + ':8443':
                self.reply(403, 'Invalid host')
                return False
            if not hmac.compare_digest(auth, self.headers.get('Authorization', '').encode()):
                self.server.failures += 1
                self.reply(401, 'Console password required')
                return False
            return True

        def do_GET(self):
            if self.valid():
                self.reply(200, """<!doctype html><meta name="viewport" content="width=device-width">
<title>pr0tect OS | Maintenance</title>
<style>body{background:#101c29;color:#e4eef4;font:17px/1.6 system-ui;max-width:38em;margin:8vh auto;padding:1em}
strong{color:#68ebce}section{background:#1b2d40;padding:1.5em;border-radius:1em}
button,input{padding:1em;max-width:90%%}button{background:#68ebce;border:0;border-radius:.5em;font-weight:bold}</style>
<strong>pr0tect OS &nbsp; / &nbsp; LAB</strong><h1>System update</h1>
<p>Build %d &nbsp; · &nbsp; Active slot %s &nbsp; · &nbsp; Forwarding disabled</p>
<section>Choose a signed .p0u file. The appliance verifies it before writing the inactive slot.
A successful update restarts this VM. Confirm the trial boot at the console to keep it.
<p><input type=file id=file accept=".p0u"></p>
<button id=apply>Verify, install and restart</button><p id=status></p></section>
<script nonce="%s">
const btn=document.querySelector('#apply'), msg=document.querySelector('#status');
btn.onclick=async()=>{
 const f=document.querySelector('#file').files[0];
 if(!f||!confirm('Install this signed update and restart?'))return;
 btn.disabled=true;msg.textContent='Uploading and verifying…';
 try{const r=await fetch('/install',{method:'POST',headers:{'X-Token':'%s'},body:f});
 msg.textContent=await r.text()}catch{msg.textContent='Check the console for status.'}
}</script>""" % (version, slot, token, token))

        def do_POST(self):
            if not self.valid():
                return
            if (self.path != '/install' or self.headers.get('X-Token') != token
                    or self.headers.get('Origin') != 'https://' + ip + ':8443'
                    or 'Transfer-Encoding' in self.headers or len(self.headers.get_all('Content-Length', [])) != 1):
                return self.reply(403, 'Request refused')
            size = int(self.headers['Content-Length'])
            if not 120 < size <= LIMIT:
                return self.reply(413, 'Invalid size')
            data = self.rfile.read(size)
            if len(data) != size or time.monotonic() >= deadline:
                return self.reply(400, 'Incomplete or expired upload')
            self.server.completed = True
            channel.sendall(size.to_bytes(4, 'big') + data)
            result = channel.recv(1)
            self.reply(200 if result == b'1' else 400, 'Verified. Restarting for trial boot.'
                       if result == b'1' else 'Rejected. Reopen maintenance at the console.')

    with Server((ip, 8443), Handler) as server:
        server.timeout = 1
        while time.monotonic() < deadline and server.failures < 8 and not server.completed:
            server.handle_request()
