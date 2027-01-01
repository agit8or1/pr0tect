"""Single session TLS update receiver. Runs as uid 65534."""
import base64
import ctypes
import hmac
import hashlib
import binascii
import http.server
import html
import json
from urllib.parse import parse_qs
import os
import secrets
import socket
import ssl
import sys
import time
from pathlib import Path

LIMIT = 256 * 1024 * 1024
# Conservative route-local MSS for the dedicated IPv4 management listener.
# Avoid oversized HTTPS segments on common VPN and tunnel paths.
MANAGEMENT_TCP_MSS = 1200


def bind_management(sock, address):
    # Permit a new console session while the previous connection is in
    # TIME_WAIT. Keep one listener per address, without SO_REUSEPORT.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if sys.platform.startswith('linux'):
        # Set before listen/SYN so the setting applies to both directions.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, MANAGEMENT_TCP_MSS)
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


def login_page(role, login_token, verifier, error=''):
    # No dashboard, privileged API token or credentials are delivered here.
    label = 'Administrator password' if verifier else 'Temporary session token'
    detail = ('Use the password you enrolled at the appliance console.' if verifier else
              'Use the temporary token displayed at the console after local authentication. '
              'Your regular password is not accepted for this session.')
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · pr0tect OS</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;
padding:24px;background:#07101b;color:#edf4ff;font:16px/1.55 system-ui,sans-serif;color-scheme:dark}
main{width:min(100%,440px);background:#101e2e;border:1px solid #293c50;border-radius:16px;padding:28px}
.brand{font-size:25px;font-weight:750;letter-spacing:-1px;margin:0}em{color:#55e4c4;font-style:normal}
h1{font-size:25px;margin:22px 0 8px}p,small,summary{color:#a0b2cb}label{display:block;margin:16px 0 5px;font-weight:600}
input,button{width:100%;padding:12px;border-radius:8px;font:inherit;border:1px solid #425776}
input{background:#0c1826;color:#edf4ff}button{background:#55e4c4;color:#07101b;font-weight:700;margin-top:22px;cursor:pointer}
:focus-visible{outline:2px solid #91bdff;outline-offset:3px}details{margin-top:20px}summary{cursor:pointer}
.error{color:#ffd08a;border:1px solid #92703f;border-radius:8px;padding:10px}
</style><main><p class="brand">pr<em>0</em>tect OS</p><h1>Sign in to management</h1>
<p>Manage your appliance through the active console session.</p>""" + (
        '<p class="error" role="alert">'+html.escape(error)+'</p>' if error else '') + """
<form method="post" action="/login">
<input type="hidden" name="csrf" value=""" + '"' + html.escape(login_token, quote=True) + '"' + """>
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" required maxlength="64" value=""" + '"' + html.escape(role, quote=True) + '"' + """>
<label for="password">""" + label + """</label>
<input id="password" name="password" type="password" autocomplete="current-password" required maxlength="128" aria-describedby="credentialHelp">
<small id="credentialHelp">""" + detail + """</small>
<button type="submit">Sign in</button></form>
<details><summary>Having trouble signing in?</summary>
<p>Verify that the certificate fingerprint matches the one displayed on the appliance console before entering credentials. If the session has expired or too many attempts fail, reopen management with console option 3 (or the authorized recovery option). The session token is not an authenticator code.</p></details>
</main></html>"""


def make_handler(authority, page, token, channel, role, password, deadline, verifier):
    # A different CSRF value protects the sign-in form, without disclosing the
    # privileged dashboard token. Only one browser session is active at a time.
    login_token = secrets.token_hex(24)
    cookie_name = '__Host-pr0tect'
    browser_session = None
    auth_key = secrets.token_bytes(32)
    accepted = None

    def receive(count):
        data=bytearray()
        while len(data)<count:
            part=channel.recv(count-len(data))
            if not part:
                raise EOFError
            data.extend(part)
        return data.decode()

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = 'pr0tect'
        sys_version = ''

        def log_message(self, *args):
            pass

        def reply(self, code, data, *, cookie=None, location=None):
            self.send_response(code)
            # Do not trigger a native browser Basic authentication popup.
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'same-origin')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src " + ("'nonce-" + token + "'" if data is page else "'none'") + "; connect-src 'self'" + (" https://raw.githubusercontent.com/agit8or1/pr0tect/main/os/channel/ https://raw.githubusercontent.com/agit8or1/pr0tect/pr0tect-lab-channel/os/channel/ https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json" if data is page and role=='admin' else "") + "; frame-ancestors 'none'; "
                             "base-uri 'none'; form-action 'self'")
            if cookie is not None:
                self.send_header('Set-Cookie', cookie_name+'='+cookie+'; Path=/; Secure; HttpOnly; SameSite=Strict'+('; Max-Age=0' if not cookie else ''))
            if location:
                self.send_header('Location', location)
            self.send_header('Content-Type', 'application/json' if self.path=='/api' else 'text/html; charset=utf-8')
            body=data.encode()
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Connection','close')
            self.end_headers()
            self.wfile.write(body)

        def admission(self):
            if self.headers.get_all('Host') != [authority]:
                self.reply(403, 'Invalid host')
                return False
            if time.monotonic() >= deadline or self.server.failures >= 8 or self.server.completed:
                self.reply(403, 'Session closed. Reopen management at the console.')
                return False
            return True

        def valid(self):
            nonlocal accepted
            # Prefer the form cookie, even if an older browser has cached
            # Basic credentials for this origin. For browser navigations and
            # fetches, require the form rather than reusing those credentials.
            cookies=self.headers.get_all('Cookie', [])
            if browser_session is not None and len(cookies)==1 and len(cookies[0])<=4096:
                values=[part.strip().partition('=')[2] for part in cookies[0].split(';')
                        if part.strip().partition('=')[0]==cookie_name]
                if len(values)==1 and hmac.compare_digest(values[0].encode(),browser_session.encode()):
                    return True
            if 'Sec-Fetch-Mode' in self.headers or 'Sec-Fetch-Site' in self.headers:
                return False
            # Explicit API clients can still authenticate using Basic without
            # any challenge. A browser form always uses the cookie instead.
            headers=self.headers.get_all('Authorization', [])
            if headers:
                if len(headers)==1 and len(headers[0])<=1024:
                    header=headers[0]
                    digest=hmac.digest(auth_key,header.encode(),'sha256')
                    if accepted is not None and hmac.compare_digest(accepted,digest):
                        return True
                    if credential_matches(header,role,password,verifier):
                        accepted=digest
                        return True
                self.server.failures += 1
            return False

        def size(self, maximum, minimum=1):
            values=self.headers.get_all('Content-Length', [])
            if ('Transfer-Encoding' in self.headers or len(values)!=1 or
                not values[0].isascii() or not values[0].isdigit() or len(values[0])>10):
                self.reply(403, 'Request refused')
                return None
            size=int(values[0])
            if not minimum<=size<=maximum:
                self.reply(413, 'Invalid size')
                return None
            return size

        def login(self):
            nonlocal browser_session, accepted
            if (self.headers.get_all('Origin')!=['https://'+authority] or
                self.headers.get_content_type()!='application/x-www-form-urlencoded'):
                return self.reply(403,'Request refused')
            size=self.size(2048)
            if size is None: return
            raw=self.rfile.read(size)
            if len(raw)!=size or time.monotonic()>=deadline:
                return self.reply(400,'Incomplete or expired sign-in')
            try:
                fields=parse_qs(raw.decode('ascii'),keep_blank_values=True,strict_parsing=True,
                               max_num_fields=3,encoding='utf-8',errors='strict')
                if set(fields)!={'username','password','csrf'} or any(len(v)!=1 for v in fields.values()):
                    raise ValueError('Invalid form')
            except (ValueError,UnicodeError):
                return self.reply(400,'Invalid sign-in form. Reload and try again.')
            if not hmac.compare_digest(fields['csrf'][0].encode(),login_token.encode()):
                return self.reply(403,'Sign-in page expired. Reload and try again.')
            header='Basic '+base64.b64encode((fields['username'][0]+':'+fields['password'][0]).encode()).decode()
            if fields['username'][0]!=role or not credential_matches(header,role,password,verifier):
                self.server.failures+=1
                error=('Too many attempts. Reopen management at the console.' if self.server.failures>=8 else
                       'Sign-in failed. Check your username and credential, then try again.')
                return self.reply(401,login_page(role,login_token,verifier,error))
            browser_session=secrets.token_urlsafe(32)
            accepted=None
            return self.reply(303,'',cookie=browser_session,location='/')

        def do_GET(self):
            if not self.admission(): return
            if self.path!='/': return self.reply(404,'Not found')
            if self.valid():
                return self.reply(200,page)
            return self.reply(401 if 'Authorization' in self.headers and not ('Sec-Fetch-Mode' in self.headers or 'Sec-Fetch-Site' in self.headers) else 200,
                              login_page(role,login_token,verifier))

        def do_POST(self):
            nonlocal browser_session, accepted
            if not self.admission(): return
            if self.path=='/login': return self.login()
            if not self.valid(): return self.reply(401,'Sign in at the management page.')
            if (self.path not in ('/install','/api') or self.headers.get_all('X-Token') != [token]
                    or self.headers.get_all('Origin') != ['https://' + authority]):
                return self.reply(403, 'Request refused')
            size=self.size(32768 if self.path=='/api' else LIMIT,1 if self.path=='/api' else 121)
            if size is None: return
            data = self.rfile.read(size)
            if len(data) != size or time.monotonic() >= deadline:
                return self.reply(400, 'Incomplete or expired upload')
            if self.path=='/api':
                channel.sendall(size.to_bytes(4,'big')+data)
                count=int.from_bytes(channel.recv(4,socket.MSG_WAITALL),'big')
                response=receive(count)
                try:
                    logging_out=json.loads(data).get('op')=='logout' and response=='{}'
                except (ValueError,AttributeError,RecursionError):
                    logging_out=False
                if logging_out:
                    browser_session=accepted=None
                    self.server.completed=True
                    return self.reply(200,response,cookie='')
                return self.reply(200,response)
            if role!='admin':
                return self.reply(403,'Read-only session')
            self.server.completed = True
            channel.sendall(bytes(4))
            channel.sendall(size.to_bytes(4, 'big') + data)
            result = channel.recv(1)
            self.reply(200 if result == b'1' else 400, 'Verified. Restarting for trial boot.'
                       if result == b'1' else 'Rejected. Reopen maintenance at the console.')

    return Handler


def management_tls_context(certfile, keyfile):
    """Modern authenticated AEAD TLS, including Windows 10 TLS 1.2 clients."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.set_ciphers('ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256')
    tls.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    tls.load_cert_chain(certfile, keyfile)
    return tls


def management_tls_reason(exc):
    # OpenSSL can omit .reason (or return a non-string). Never expose client
    # addresses, request contents, or arbitrary exception text on the console.
    if isinstance(exc, TimeoutError):
        return 'HANDSHAKE_TIMEOUT'
    reason = getattr(exc, 'reason', None)
    if isinstance(reason, str) and 0 < len(reason) <= 64 and all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_' for c in reason):
        return reason
    if isinstance(exc, ssl.SSLEOFError):
        return 'CLIENT_DISCONNECTED'
    return 'TLS_ERROR' if isinstance(exc, ssl.SSLError) else 'CONNECTION_INTERRUPTED'


def management_tls_hint(reason):
    if reason in ('HTTP_REQUEST', 'WRONG_VERSION_NUMBER'):
        return 'Use the complete https:// URL, not http://.'
    if reason in ('UNSUPPORTED_PROTOCOL', 'VERSION_TOO_LOW', 'NO_SHARED_CIPHER', 'TLSV1_ALERT_PROTOCOL_VERSION'):
        return 'Client needs TLS 1.2 or 1.3 with a supported cipher.'
    if reason in ('TLSV1_ALERT_UNKNOWN_CA', 'SSLV3_ALERT_BAD_CERTIFICATE', 'TLSV1_ALERT_CERTIFICATE_UNKNOWN'):
        return 'Verify the console certificate fingerprint and client trust.'
    if reason in ('HANDSHAKE_TIMEOUT', 'CLIENT_DISCONNECTED', 'UNEXPECTED_EOF_WHILE_READING', 'CONNECTION_INTERRUPTED'):
        return 'Client stopped before TLS completed; retry from the LAN.'
    return 'Retry the exact HTTPS URL; check client and upstream network.'


def management_transport_disconnect(exc):
    # Expected browser aborts must not consume authentication attempts.
    return isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, ssl.SSLEOFError))


def accept_management_tls(listener, tls, report):
    sock, addr = listener.accept()
    try:
        sock.settimeout(8)
        return tls.wrap_socket(sock, server_side=True), addr
    except (ssl.SSLError, TimeoutError) as exc:
        sock.close()
        # Report protocol-level failures locally without client IPs or payloads.
        report(management_tls_reason(exc))
        raise
    except OSError:
        sock.close()
        report('CONNECTION_INTERRUPTED')
        raise


def serve(ip, version, slot, password, channel,role='admin',deadline=None,verifier=None):
    tls = management_tls_context('/run/cert', '/run/key')
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("Cannot set no_new_privs")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    token = secrets.token_hex(24)
    if deadline is None:
        deadline = time.monotonic() + 1800
    page=Path('/dashboard.html').read_text().replace('/* MIGRATION */',Path('/migration.js').read_text()).replace('NONCE_VALUE',token).replace('BUILD_VALUE',str(version)).replace('SLOT_VALUE',slot)

    class Server(http.server.HTTPServer):
        failures = 0
        completed = False
        handshake_reports = 0

        def server_bind(self):
            bind_management(self.socket, self.server_address)

        def get_request(self):
            def report(reason):
                if self.handshake_reports < 3:
                    print('Management TLS handshake failed: '+reason,flush=True)
                    print(management_tls_hint(reason),flush=True)
                    self.handshake_reports += 1
            return accept_management_tls(self.socket, tls, report)

        def handle_error(self, *args):
            if not management_transport_disconnect(sys.exc_info()[1]):
                self.failures += 1

    Handler=make_handler(ip+':8443',page,token,channel,role,password,deadline,verifier)
    with Server((ip, 8443), Handler) as server:
        # Announce credentials only when the restricted listener is ready.
        if verifier:
            print('https://' + ip + ':8443/  |  Username: '+role+'  |  Use your existing administrator password.',flush=True)
        else:
            print('https://' + ip + ':8443/', role, password, '(MFA-gated session token)', flush=True)
        server.timeout = 1
        while time.monotonic() < deadline and server.failures < 8 and not server.completed:
            server.handle_request()
        if server.failures >= 8:
            print('Management session closed after repeated failures. Reopen at console.',flush=True)
        elif time.monotonic() >= deadline:
            print('Management session expired. Reopen at console.',flush=True)

