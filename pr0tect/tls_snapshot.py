"""Linux supervisor-owned TLS generations. Only file descriptors cross the worker channel."""
from contextlib import ExitStack
import hashlib
import os
import ssl

from cryptography import x509

from .identity import MAX_FILE, verify_server
from .profile import Invalid


# Some Python builds do not expose the Linux fcntl seal constants.
def _check_seals(fd, install=False):
    import fcntl
    seals = (getattr(fcntl, 'F_SEAL_SEAL', 1) | getattr(fcntl, 'F_SEAL_SHRINK', 2)
             | getattr(fcntl, 'F_SEAL_GROW', 4) | getattr(fcntl, 'F_SEAL_WRITE', 8))
    if install:
        fcntl.fcntl(fd, getattr(fcntl, 'F_ADD_SEALS', 1033), seals)
    if fcntl.fcntl(fd, getattr(fcntl, 'F_GET_SEALS', 1034)) & seals != seals:
        raise Invalid('Expected a sealed TLS identity.')


def _seal(stack, data):
    fd = os.memfd_create('gateway-tls', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    stack.callback(os.close, fd)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'wb', closefd=False) as stream:
        stream.write(data)
    _check_seals(fd, install=True)
    return fd


def load(fds, hostname, fingerprint):
    """Verify the exact sealed bytes before selecting a new context."""
    if len(fds) != 2:
        raise Invalid('Missing TLS identity or issuer bundle.')
    bundle, authority = fds
    for fd in fds:
        _check_seals(fd)
    roots = os.pread(authority, MAX_FILE + 1, 0)
    if not 0 < len(roots) <= MAX_FILE:
        raise Invalid('Invalid issuer bundle.')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    ctx.load_cert_chain(f'/proc/self/fd/{bundle}', password=lambda: b'')
    der = verify_server(ctx, hostname, roots)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise Invalid('Worker identity does not match the supervisor.')
    return x509.load_der_x509_certificate(der), ctx


class Snapshot:
    """Hold only the active generation. Sent descriptors have independent lifetimes."""
    def __init__(self, bundle, roots, hostname, fingerprint, version):
        self.version = version
        with ExitStack() as stack:
            self.fds = (_seal(stack, bundle), _seal(stack, roots))
            load(self.fds, hostname, fingerprint)
            self._resources = stack.pop_all()

    def close(self):
        self._resources.close()
