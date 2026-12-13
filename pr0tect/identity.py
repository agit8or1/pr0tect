"""Protocol-independent X.509 asset records and externally managed server identities."""
import json
import os
import ssl
import stat
from datetime import timedelta

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization

from .certificates import LabTLS, ROTATE_BEFORE, _staged
from .profile import Invalid, _utc, identifier
from .store import stamp, utcnow

MAX_FILE = 1024 * 1024


def read_file(path, *, secret=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            raise Invalid('Expected a bounded certificate file.')
        if secret and (info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise Invalid('The key must be private to the current operator.')
        data = stream.read(MAX_FILE + 1)
        if not data or len(data) > MAX_FILE or (not secret and b'PRIVATE KEY' in data):
            raise Invalid('Expected a separate public certificate file.')
        return data


def describe(raw):
    try:
        cert = (x509.load_pem_x509_certificate(raw) if raw.startswith(b'-----BEGIN')
                else x509.load_der_x509_certificate(raw))
        try:
            uses = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            uses = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = [str(s.value) for s in san if isinstance(s, (x509.DNSName, x509.IPAddress))]
        except x509.ExtensionNotFound:
            names = []
        return dict(sha256=cert.fingerprint(hashes.SHA256()).hex(),
                    serial=format(cert.serial_number, 'x'), issuer=cert.issuer.rfc4514_string()[:256],
                    subject=cert.subject.rfc4514_string()[:256], names=names[:64], name_count=len(names),
                    usages=[oid.dotted_string for oid in uses][:32],
                    valid_from=stamp(cert.not_valid_before_utc), expires=stamp(cert.not_valid_after_utc))
    except (ValueError, x509.DuplicateExtension) as exc:
        raise Invalid('Invalid public certificate.') from exc


def health(item, now):
    remaining = _utc(item['expires']) - now
    status = ('not_yet_valid' if _utc(item['valid_from']) > now else
              'expired' if remaining <= timedelta() else
              'critical' if remaining <= ROTATE_BEFORE else
              'renew_soon' if remaining <= timedelta(days=30) else 'current')
    return dict(item, days_left=remaining.days, status=status)


def assets(inventory, service=None):
    inventory.require()
    if service is None:
        rows = inventory._db.execute("SELECT DISTINCT service FROM revisions WHERE tenant=?",
                                     (inventory.tenant,)).fetchall()
        merged = [dict(cert, service=row[0]) for row in rows for cert in assets(inventory, row[0])]
        return sorted(merged, key=lambda item: (item['expires'], item['service']))
    inventory.show(service)
    rows = inventory._db.execute("""SELECT metadata FROM events WHERE tenant=? AND service=?
                                    AND kind='certificate_asset' ORDER BY id DESC""",
                                 (inventory.tenant, service))
    now, latest = utcnow(), {}
    for row in rows:
        entry = json.loads(row[0])
        if entry['label'] not in latest:
            latest[entry['label']] = health(dict(entry, deployment='unknown', verification='unknown'), now)
    return sorted(latest.values(), key=lambda item: item['expires'])


def track(inventory, service, label, protocol, purpose, path, *, port=None):
    inventory.require(admin=True)
    if purpose not in ('server', 'client', 'issuer', 'signing', 'other'):
        raise Invalid('Invalid certificate purpose.')
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise Invalid('Invalid service port.')
    entry = dict(describe(read_file(path)), label=identifier(label), protocol=identifier(protocol),
                 purpose=purpose, port=port, operator=inventory.user)
    with inventory._write():
        previous = next((x for x in assets(inventory, service) if x['label'] == label), None)
        entry['previous'] = previous['sha256'] if previous else None
        entry['observed_at'] = stamp(utcnow())
        inventory._event(service, 'certificate_asset', entry)
    return health(entry, utcnow())


def verify_server(ctx, name, roots):
    """Exercise platform X.509 chain and SAN checks entirely in memory."""
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trust.hostname_checks_common_name = False
    trust.load_verify_locations(cadata=roots.decode('ascii'))
    a, b, c, d = (ssl.MemoryBIO() for _ in range(4))
    client = trust.wrap_bio(a, b, server_hostname=name)
    server = ctx.wrap_bio(c, d, server_side=True)
    ready = set()
    for _ in range(12):
        for side, output, target in ((client, b, c), (server, d, a)):
            if side not in ready:
                try:
                    side.do_handshake()
                    ready.add(side)
                except ssl.SSLWantReadError:
                    pass
            target.write(output.read())
        if len(ready) == 2:
            return
    raise Invalid('The candidate TLS identity did not complete verification.')


class ManagedTLS(LabTLS):
    """Watch a separate PEM chain, its key and the explicit issuer trust file."""
    def __init__(self, directory, inventory, service, chain, key, roots):
        super().__init__(directory, inventory, service)
        self.chain, self.key, self.public_root = chain, key, roots
        self.warning = None
        self.failed = False

    def refresh(self, *, rotate=False):
        self.inventory.require(admin=True)
        if rotate:
            raise Invalid('This certificate is renewed by its external issuer.')
        try:
            chain = read_file(self.chain)
            raw_key = read_file(self.key, secret=True)
            roots = read_file(self.public_root)
            cert = x509.load_pem_x509_certificate(chain)
            key = serialization.load_pem_private_key(raw_key, password=None)
            if cert.public_key() != key.public_key():
                raise Invalid('Key mismatch.')
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(self.protocols)
            with _staged(self.folder, chain + b'\n' + raw_key) as temp:
                ctx.load_cert_chain(temp, password=lambda: b'')
            verify_server(ctx, self.hostname, roots)
            if not self.active or cert != self.active[0]:
                self._event('managed_certificate_loaded')
            if self.failed:
                self._event('managed_certificate_recovered')
            self.failed = False
            self.active = cert, ctx
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm, x509.DuplicateExtension):
            if not self.failed:
                self._event('managed_certificate_rejected')
            self.failed = True
            raise Invalid('Certificate reload failed. Check the chain, DNS name, key and issuer.') from None
        finally:
            if self.active and self.active[0].not_valid_after_utc - utcnow() <= ROTATE_BEFORE:
                if self.warning != self.active[0].serial_number:
                    self._event('certificate_expiring')
                    self.warning = self.active[0].serial_number
        return self.status()
