"""Local test issuer and validated TLS context swaps for the Linux lab."""
import asyncio
import os
import ssl
import tempfile
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .profile import Invalid, _host, identifier
from .registry import ROTATE_BEFORE
from .store import _private, stamp, utcnow

PEM = serialization.Encoding.PEM


def lab_name(name):
    name = _host(name)
    if name != 'localhost' and not name.endswith(('.test', '.example')):
        raise Invalid('The test issuer accepts only localhost, .test or .example names.')
    return name


def _subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def _bundle(cert, key):
    return cert.public_bytes(PEM) + key.private_bytes(
        PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _read(bundle):
    cert = x509.load_pem_x509_certificate(bundle)
    key = serialization.load_pem_private_key(bundle, password=None)
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise Invalid('Certificate key mismatch.')
    return cert, key


def _issue(now, common_name, *, issuer=None, hostname=None, client=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = _subject(common_name)
    root = issuer is None
    signer, authority = (key, name) if root else (issuer[1], issuer[0].subject)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(authority)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(days=365 if root else 30))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
               .add_extension(x509.BasicConstraints(ca=root, path_length=0 if root else None), True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, root, root,
                                           None, None), True))
    if not root:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]), False))
    return _bundle(builder.sign(signer, hashes.SHA256()), key)


@contextmanager
def _staged(directory, payload):
    handle = tempfile.NamedTemporaryFile(dir=directory, delete=False)
    path = Path(handle.name)
    try:
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        yield path
    finally:
        path.unlink(missing_ok=True)


def _validate(path, authority, hostname, now):
    _private(path)
    cert, _ = _read(path.read_bytes())
    cert.verify_directly_issued_by(authority)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if (list(names) != [x509.DNSName(hostname)] or ExtendedKeyUsageOID.SERVER_AUTH not in usage
            or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not cert.not_valid_before_utc <= now < cert.not_valid_after_utc
            or cert.not_valid_after_utc > authority.not_valid_after_utc):
        raise Invalid('Candidate certificate identity or validity failed.')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['http/1.1'])
    context.load_cert_chain(path)
    return cert, context


class LabTLS:
    """Select a fully loaded context for each new handshake. Existing sockets keep theirs."""
    def __init__(self, directory, inventory, service):
        inventory.require(admin=True)
        profile = inventory.show(service)
        if not profile['approved_sha256'] or 'hostname' not in profile['profile']:
            raise Invalid('Approve a profile with a hostname before issuing a certificate.')
        self.hostname = lab_name(profile['profile']['hostname'])
        self.service = identifier(service)
        self.inventory = inventory
        self.folder = directory / ('lab-ca-' + inventory.tenant)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        _private(self.folder, True)
        self.live = self.folder / ('leaf-' + self.service + '.pem')
        self.public_root = self.folder / 'trust.pem'
        self.active = None
        self.shared = False
        self.snapshot = None
        self.valid_until = None
        self.protocols = ['http/1.1']
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.sni_callback = self._select

    @contextmanager
    def _share(self, bundle, roots, fingerprint, version):
        from .tls_snapshot import Snapshot
        if not self.shared or (self.snapshot is not None and self.snapshot.version == version):
            yield
            return
        replacement = Snapshot(bundle, roots, self.hostname, fingerprint, version)
        try:
            yield
        except BaseException:
            replacement.close()
            raise
        if self.snapshot is not None:
            self.snapshot.close()
        self.snapshot = replacement

    def _select(self, connection, server_name, initial):
        if not server_name or server_name.lower() != self.hostname:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        if not self.active or (self.valid_until or self.active[0].not_valid_after_utc) <= utcnow():
            return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
        connection.context = self.active[1]
        return None

    def _issuer(self, now):
        source = self.folder / 'issuer.pem'
        if not source.exists():
            if self.public_root.exists() or self.live.exists():
                raise Invalid('Missing test issuer. Refusing automatic trust replacement.')
            with _staged(self.folder, _issue(now, 'pr0tect private lab issuer')) as path:
                os.replace(path, source)
        _private(source)
        cert, key = _read(source.read_bytes())
        cert.verify_directly_issued_by(cert)
        if (not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not cert.not_valid_before_utc <= now < cert.not_valid_after_utc):
            raise Invalid('Test issuer invalid or expired.')
        public = cert.public_bytes(PEM)
        if not self.public_root.exists():
            with _staged(self.folder, public) as path:
                os.replace(path, self.public_root)
        _private(self.public_root)
        if self.public_root.read_bytes() != public:
            raise Invalid('Test issuer does not match the existing trust anchor.')
        return cert, key

    def _event(self, kind):
        with self.inventory._write():
            self.inventory._event(self.service, kind, {})

    def refresh(self, *, rotate=False):
        import fcntl
        self.inventory.require(admin=True)
        # Coordinate multiple local commands with the running gateway.
        fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            now = utcnow()
            issuer = self._issuer(now)
            if self.live.exists():
                try:
                    self.active = _validate(self.live, issuer[0], self.hostname, now)
                except Invalid:
                    # A changed hostname or expired disk copy needs a verified successor.
                    rotate = True
            if self.active and self.active[0].not_valid_after_utc - now <= ROTATE_BEFORE:
                self._event('certificate_expiring')
                rotate = True
            if rotate or self.active is None:
                candidate = _issue(now, 'pr0tect web lab', issuer=issuer, hostname=self.hostname)
                with _staged(self.folder, candidate) as path:
                    replacement = _validate(path, issuer[0], self.hostname, now)
                    os.replace(path, self.live)
                    self.active = replacement
                self._event('certificate_issued')
            self.active[1].set_alpn_protocols(self.protocols)
            status = self.status()
            if self.shared:
                from .identity import read_file
                with self._share(read_file(self.live, secret=True), issuer[0].public_bytes(PEM),
                                 status['sha256'], status['sha256']):
                    pass
            return status
        except Exception:
            self._event('certificate_renewal_failed')
            raise Invalid('Certificate refresh failed. Check the private lab issuer and events.') from None
        finally:
            os.close(fd)

    def status(self):
        if self.active is None:
            raise Invalid('No active lab certificate.')
        cert = self.active[0]
        return dict(tenant=self.inventory.tenant, service=self.service, hostname=self.hostname,
                    expires=stamp(cert.not_valid_after_utc), sha256=cert.fingerprint(hashes.SHA256()).hex(),
                    trust_file=str(self.public_root))

    async def watch(self, interval=60):
        while True:
            await asyncio.sleep(interval)
            try:
                self.refresh()
            except Invalid:
                # Keep serving the last valid context. The next interval retries.
                continue


def probe_upstream(inventory, service, trust):
    """Verify the declared origin name against a loopback-only TLS fixture."""
    import socket
    from urllib.parse import urlsplit

    inventory.require(admin=True)
    record = inventory.show(service)
    origin = urlsplit(record['profile'].get('upstream', ''))
    if not record['approved_sha256'] or origin.scheme != 'https' or not origin.hostname:
        raise Invalid('An approved HTTPS upstream is required.')
    name = lab_name(origin.hostname)
    try:
        context = ssl.create_default_context(cafile=trust)
        with socket.create_connection(('127.0.0.1', origin.port or 443), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=name) as peer:
                return dict(service=service, identity=name, protocol=peer.version())
    except OSError as error:
        event = ('upstream_identity_mismatch' if isinstance(error, ssl.SSLCertVerificationError)
                 else 'upstream_tls_unavailable')
        with inventory._write():
            inventory._event(service, event, {})
        raise Invalid('Upstream TLS verification failed. Review service events.') from None
