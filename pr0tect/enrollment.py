"""First administrator only. Possession of the private installer link proves VM access."""
import base64
from contextlib import closing
import hashlib
import hmac
from html import escape
from pathlib import Path
import secrets
import time
from urllib.parse import parse_qs

from . import access, operators
from .profile import Invalid
from .transport import Refused

FORM = Path(__file__).with_name('ui') / 'setup.html'


def occupied(db):
    return db.execute('SELECT 1 FROM operators WHERE tenant=? LIMIT 1', (operators.TENANT,)).fetchone()


def page(error='', ticket='', seed=None, name=''):
    html = FORM.read_text()
    if seed:
        import qrcode
        from qrcode.image.svg import SvgPathFillImage
        key = base64.b32encode(seed).decode()
        uri = f'otpauth://totp/pr0tect:Administrator?secret={key}&issuer=pr0tect'
        svg = qrcode.make(uri, image_factory=SvgPathFillImage).to_string()
        html = html.replace('@@QR@@', base64.b64encode(svg).decode()).replace('@@KEY@@', key)
    start, rest = html.split('<!-- start -->')
    claim, rest = rest.split('<!-- enroll -->')
    enroll, end = rest.split('<!-- end -->')
    html = start + (enroll if seed else claim) + end
    html = html.replace('@@ERROR@@', error).replace('@@TICKET@@', ticket).replace('@@NONCE@@', secrets.token_hex(16))
    # Substitute submitted text last so template markers cannot be expanded.
    html = html.replace('@@NAME@@', escape(name[:63], quote=True))
    return 'text/html; charset=utf-8', html.encode()


class Enrollment:
    def __init__(self):
        self.pending = None

    def submit(self, path, target, body, peer):
        try:
            fields = parse_qs(body.decode(), strict_parsing=True, max_num_fields=5, keep_blank_values=True)
            expected = {'claim'} if target == b'/setup/start' else {'ticket','name','password','confirm','code'}
            if fields.keys() != expected or any(len(v) != 1 for v in fields.values()):
                raise ValueError
            data = {k:v[0] for k,v in fields.items()}
        except ValueError:
            raise Refused(400) from None
        with closing(operators.connect(path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if occupied(db):
                self.pending = None
                raise Refused(403)
            row = db.execute('SELECT digest FROM setup WHERE expires>?', (time.time(),)).fetchone()
            expired = 'Open the latest private setup link. If it expired, run repair on the VM.'
            if not row:
                self.pending = None
                return page(expired)
            if 'claim' in data:
                digest = hashlib.sha256(data['claim'].strip().encode()).digest()
                if not hmac.compare_digest(row[0], digest):
                    return page(expired)
                if not self.pending or self.pending[:2] != (digest, peer):
                    self.pending = (digest, peer, secrets.token_urlsafe(32), secrets.token_bytes(20))
                return page('', *self.pending[2:])
            if (not self.pending or self.pending[:2] != (row[0], peer)
                    or not hmac.compare_digest(self.pending[2].encode(), data['ticket'].encode())):
                return page(expired)
            ticket, seed = self.pending[2:]
            if data['password'] != data['confirm']:
                return page('Passwords do not match. Re-enter both passwords and the current code.', ticket, seed, data['name'])
            login = access.Login(operators.TENANT, data['name'], data['password'], data['code'])
            try:
                access.register(db, login, seed)
            except Invalid as exc:
                return page(str(exc), ticket, seed, data['name'])
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='gateway_roles'").fetchone():
                db.execute("INSERT INTO gateway_roles VALUES(?,'platform','[]')",(login.name,))
            db.execute('DELETE FROM setup')
            self.pending = None
            return login.name
