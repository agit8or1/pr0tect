"""Offline delegation and publication for the loopback pilot. The ledger lives outside backups."""
import json
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .coverage import fingerprint
from .profile import Invalid, _utc
from .simulation import preview
from .store import stamp, utcnow
from .validation import assessment


def public(key):
    return key.public_key().public_bytes_raw().hex()


def sign(key, domain, data):
    return key.sign((domain + ':' + fingerprint(data)).encode()).hex()


def verify(key, domain, data, signature):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(signature), (domain + ':' + fingerprint(data)).encode())
    except (InvalidSignature, ValueError, TypeError):
        raise Invalid('Invalid issuer or signature.') from None


def delegate(root, epoch, publisher, revoked):
    data = dict(epoch=epoch, issuer=publisher, revoked=sorted(revoked))
    return dict(data=data, signature=sign(root, 'pilot-authority-v1', data))


class Trust:
    """Pinned root and independent, persistent high-water marks for the lab operator."""
    def __init__(self, ledger, root):
        self.db, self.root = ledger, root
        with ledger:
            ledger.execute('CREATE TABLE IF NOT EXISTS delegation(slot INTEGER PRIMARY KEY, packet TEXT)')
            ledger.execute('''CREATE TABLE IF NOT EXISTS watermark(
              tenant TEXT, service TEXT, revision INTEGER, digest TEXT, PRIMARY KEY(tenant,service))''')
            ledger.execute('''CREATE TABLE IF NOT EXISTS quarantine(
              tenant TEXT, service TEXT, digest TEXT, PRIMARY KEY(tenant,service,digest))''')

    def current(self):
        row = self.db.execute('SELECT packet FROM delegation WHERE slot=1').fetchone()
        if not row:
            raise Invalid('Provision a current independent trust anchor first.')
        packet = json.loads(row[0])
        verify(self.root, 'pilot-authority-v1', packet['data'], packet['signature'])
        return packet['data']

    def recover(self, packet):
        data = packet['data']
        verify(self.root, 'pilot-authority-v1', data, packet['signature'])
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            old = self.current() if self.db.execute('SELECT 1 FROM delegation').fetchone() else None
            required = set(old['revoked']) if old else set()
            if old and old['issuer'] != data['issuer']:
                required.add(old['issuer'])
            if (type(data['epoch']) is not int or data['epoch'] <= (old['epoch'] if old else 0) or
                    not required.issubset(data['revoked']) or data['issuer'] in data['revoked'] or
                    self.root == data['issuer'] or len(bytes.fromhex(data['issuer'])) != 32):
                raise Invalid('Stale authority, missing revocation or reused key.')
            self.db.execute('INSERT OR REPLACE INTO delegation VALUES(1,?)', (json.dumps(packet),))

    def validate(self, bundle, tenant, service, now, *, accept=False):
        token, key = bundle['data'], self.current()
        verify(key['issuer'], 'pilot-monitor-v1', token, bundle['signature'])
        rule = token['rule']
        binding = rule['binding']
        scope = tenant, service
        if (token['epoch'] != key['epoch'] or token['issuer'] != key['issuer'] or
                (binding['tenant'], binding['service']) != scope or rule['action'] != 'monitor' or
                not _utc(token['issued']) <= now < _utc(rule['expires']) or
                type(token['revision']) is not int or token['revision'] < 1 or
                token['digest'] != fingerprint(rule)):
            raise Invalid('Stale, expired or mismatched bundle.')
        if self.db.execute('SELECT 1 FROM quarantine WHERE tenant=? AND service=? AND digest=?',
                           (*scope, token['digest'])).fetchone():
            raise Invalid('Rule in quarantine.')
        if accept:
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                if key != self.current():
                    raise Invalid('Trust changed during acceptance.')
                updated = self.db.execute("""INSERT INTO watermark VALUES(?,?,?,?)
                    ON CONFLICT(tenant, service) DO UPDATE SET revision=excluded.revision,digest=excluded.digest
                    WHERE excluded.revision > watermark.revision""",
                    (*scope, token['revision'], fingerprint(token)))
                if not updated.rowcount:
                    raise Invalid('Replayed bundle.')
        return token

    def active(self, token):
        row = self.db.execute('SELECT revision, digest FROM watermark WHERE tenant=? AND service=?',
                              (token['rule']['binding']['tenant'], token['rule']['binding']['service'])).fetchone()
        return row and tuple(row) == (token['revision'], fingerprint(token))


def publish(inv, service, assessment_id, approved_digest, signer, trust, revision):
    """Explicit monitor approval. Re-read the authenticated review and current inventory."""
    decision = assessment(inv, service, assessment_id)
    key = trust.current()
    now = utcnow()
    if (decision['status'] != 'reviewable' or approved_digest != decision['digest'] or
            not timedelta(0) <= now - _utc(decision['tested']) < timedelta(minutes=30) or
            public(signer) != key['issuer'] or type(revision) is not int or revision < 1):
        raise Invalid('A current, approved assessment and delegated publisher are required.')
    test = preview(inv, service, json.dumps(decision['candidate']).encode())
    if (test['sha256'] != approved_digest or
            any(test[k] != v for k, v in decision['results'].items())):
        raise Invalid('Evidence or simulation changed. Review again.')
    data = dict(rule=test['candidate'], assessment=assessment_id, digest=approved_digest,
                revision=revision, epoch=key['epoch'], issuer=key['issuer'],
                issued=stamp(now), approved_by=inv.user)
    return dict(data=data, signature=sign(signer, 'pilot-monitor-v1', data))
