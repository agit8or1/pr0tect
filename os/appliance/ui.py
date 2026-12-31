"""Single session TLS update receiver. Runs as uid 65534."""
import base64
import ctypes
import hmac
import hashlib
import binascii
import http.server
import os
import secrets
import socket
import ssl
import time
from pathlib import Path

LIMIT = 256 * 1024 * 1024


def bind_management(sock, address):
    # Permit a new console session while the previous connection is in
    # TIME_WAIT. Keep one listener per address, without SO_REUSEPORT.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(address)


def credential_matches(header,role,password,verifier=None):
    if verifier is None:
        return hmac.compare_digest(b'Basic '+base64.b64encode((role+':'+password).encode()), header.encode())
    try:
        if len(verifier)!=48 or not header.startswith('Basic ') or len(header)>1024: return False
        name,word=base64.b64decode(header[6:],validate=True).decode('utf-8').split(':',1)
        if name!=role or not 15<=len(word)<=128: return False
        return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',word.encode(),verifier[:16],600000),verifier[16:])
    except (ValueError,UnicodeError,binascii.Error): return False


def serve(ip, version, slot, password, channel,role='admin',deadline=None,verifier=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain('/run/cert', '/run/key')
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("Cannot set no_new_privs")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    token = secrets.token_hex(24)
    # Cache only a keyed digest of a verified header; never retain plaintext.
    auth_key=secrets.token_bytes(32)
    accepted=None
    if deadline is None:
        deadline = time.monotonic() + 1800
    page=Path('/dashboard.html').read_text().replace('/* MIGRATION */',Path('/migration.js').read_text()).replace('NONCE_VALUE',token).replace('BUILD_VALUE',str(version)).replace('SLOT_VALUE',slot)
    def receive(count):
        data=bytearray()
        while len(data)<count:
            part=channel.recv(count-len(data))
            if not part:
                raise EOFError
            data.extend(part)
        return data.decode()


    class Server(http.server.HTTPServer):
        failures = 0
        completed = False

        def server_bind(self):
            bind_management(self.socket, self.server_address)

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
            self.send_header('Content-Type', 'application/json' if self.path=='/api' else 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(data.encode())

        def valid(self):
            if self.headers.get('Host') != ip + ':8443':
                self.reply(403, 'Invalid host')
                return False
            nonlocal accepted
            header=self.headers.get('Authorization','')
            digest=hmac.digest(auth_key,header.encode(),'sha256')
            if accepted is None or not hmac.compare_digest(accepted,digest):
                if credential_matches(header,role,password,verifier):
                    accepted=digest
                else:
                    self.server.failures += 1
                    self.reply(401, 'Administrator password required')
                    return False
            return True

        def do_GET(self):
            if self.valid():
                self.reply(200,page)

        def do_POST(self):
            if not self.valid():
                return
            if (self.path not in ('/install','/api') or self.headers.get('X-Token') != token
                    or self.headers.get('Origin') != 'https://' + ip + ':8443'
                    or 'Transfer-Encoding' in self.headers or len(self.headers.get_all('Content-Length', [])) != 1):
                return self.reply(403, 'Request refused')
            size = int(self.headers['Content-Length'])
            if not (0 < size <= 32768 if self.path=='/api' else 120 < size <= LIMIT):
                return self.reply(413, 'Invalid size')
            data = self.rfile.read(size)
            if len(data) != size or time.monotonic() >= deadline:
                return self.reply(400, 'Incomplete or expired upload')
            if self.path=='/api':
                channel.sendall(size.to_bytes(4,'big')+data)
                count=int.from_bytes(channel.recv(4,socket.MSG_WAITALL),'big')
                return self.reply(200,receive(count))
            if role!='admin':
                return self.reply(403,'Read-only session')
            self.server.completed = True
            channel.sendall(bytes(4))
            channel.sendall(size.to_bytes(4, 'big') + data)
            result = channel.recv(1)
            self.reply(200 if result == b'1' else 400, 'Verified. Restarting for trial boot.'
                       if result == b'1' else 'Rejected. Reopen maintenance at the console.')

    with Server((ip, 8443), Handler) as server:
        # Announce credentials only when the restricted listener is ready.
        if verifier:
            print('https://' + ip + ':8443/  |  Username: '+role+'  |  Use your existing administrator password.',flush=True)
        else:
            print('https://' + ip + ':8443/', role, password, '(MFA-gated session token)', flush=True)
        server.timeout = 1
        while time.monotonic() < deadline and server.failures < 8 and not server.completed:
            server.handle_request()
