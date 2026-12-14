"""Protocol-independent X.509 asset records and externally managed server identities."""
import hashlib
import os
import ssl
import sqlite3
import stat

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization

from .certificates import LabTLS, _staged
from .registry import ROTATE_BEFORE, assets, health
from .profile import Invalid, identifier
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
        entry['previous'] = None
        if previous:
            entry['previous'] = (previous['previous'] if previous['sha256'] == entry['sha256']
                                 else previous['sha256'])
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
            return client.getpeercert(binary_form=True)
    raise Invalid('The candidate TLS identity did not complete verification.')


def _server_chain(chain):
    """Require an ordered, duplicate-free PEM chain, leaf first."""
    certificates = x509.load_pem_x509_certificates(chain)
    if not 1 <= len(certificates) <= 16 or len(set(certificates)) != len(certificates):
        raise Invalid('Invalid server chain length or duplicate certificate.')
    now = utcnow()
    for cert in certificates:
        if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            raise Invalid('Certificate outside its validity window.')
    for child, issuer in zip(certificates, certificates[1:]):
        child.verify_directly_issued_by(issuer)
        if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise Invalid('Expected a certificate authority in the chain.')
    return certificates


class ManagedTLS(LabTLS):
    """Watch a separate PEM chain, its key and the explicit issuer trust file."""
    def __init__(self, directory, inventory, service, chain, key, roots):
        super().__init__(directory, inventory, service)
        self.chain, self.key, self.public_root = chain, key, roots
        self.version = self.previous_version = None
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
            certs = _server_chain(chain)
            cert = certs[0]
            key = serialization.load_pem_private_key(raw_key, password=None)
            if cert.public_key() != key.public_key():
                raise Invalid('Key mismatch.')
            # Re-encode only the selected certificates and matching key. Ignore
            # unrelated PEM data in the private key file.
            public = b''.join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
            bundle = public + key.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption())
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            version = hashlib.sha256(public + b'\0' + roots).hexdigest()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(self.protocols)
            with _staged(self.folder, bundle) as temp:
                ctx.load_cert_chain(temp, password=lambda: b'')
            verify_server(ctx, self.hostname, roots)
            valid_until = min(c.not_valid_after_utc for c in certs)
            # Publish a new snapshot only after the audit transaction succeeds.
            with self._share(bundle, roots, fingerprint, version):
                changed = version != self.version
                warning = valid_until - utcnow() <= ROTATE_BEFORE and self.warning != version
                if changed or self.failed or warning:
                    with self.inventory._write():
                        if changed:
                            previous = self.status()['sha256'] if self.active else None
                            self.inventory._event(self.service, 'managed_certificate_loaded', dict(
                                sha256=fingerprint, previous=previous, certificates=len(certs),
                                restored_previous=version == self.previous_version,
                                expires=stamp(cert.not_valid_after_utc), chain_expires=stamp(valid_until)))
                        if self.failed:
                            self.inventory._event(self.service, 'managed_certificate_recovered', {})
                        if warning:
                            self.inventory._event(self.service, 'certificate_expiring', {})
                if changed:
                    self.previous_version, self.version = self.version, version
                if warning:
                    self.warning = version
                self.valid_until = valid_until
                self.failed = False
                self.active = cert, ctx
        except (OSError, ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, sqlite3.Error,
                x509.DuplicateExtension, x509.ExtensionNotFound):
            if not self.failed:
                try:
                    self._event('managed_certificate_rejected')
                except (sqlite3.Error, Invalid):
                    pass
            self.failed = True
            raise Invalid('Certificate reload failed. Check the chain, DNS name, key, issuer and audit store.') from None
        return self.status()
