"""Native Windows Schannel TLS 1.2 regression against the real loopback handler.

This is Windows Server CI evidence, not a Windows 10 desktop or installed ISO.
No machine trust store or OS security settings are modified.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_ui import Fixture


@unittest.skipUnless(os.name == "nt", "requires Windows Schannel")
class SchannelManagement(unittest.TestCase):
    def test_tls12_certificate_and_login_page(self):
        curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
        version = subprocess.run([str(curl), "--version"], check=True,
                                 capture_output=True, text=True, timeout=15).stdout
        print(version.splitlines()[0], flush=True)
        self.assertIn("Schannel", version, "must use native Schannel, not another TLS backend")
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            cert = p / "cert.pem"
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                            "-days", "1", "-subj", "/CN=pr0tect",
                            "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", str(p / "key.pem"), "-out", str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            fixture = Fixture(p)
            try:
                base = [str(curl), "--silent", "--show-error", "--fail",
                        "--noproxy", "*", "--tlsv1.2", "--tls-max", "1.2",
                        "--connect-timeout", "5", "--max-time", "10"]
                untrusted = subprocess.run(base + [fixture.url + "/"], capture_output=True, timeout=15)
                self.assertIn(untrusted.returncode, (35, 60), "ephemeral certificate unexpectedly trusted")
                trusted = subprocess.run(base + ["--cacert", str(cert), fixture.url + "/"],
                                         capture_output=True, timeout=15)
                self.assertEqual(trusted.returncode, 0, trusted.stderr.decode("utf-8", "replace"))
                page = trusted.stdout.decode("utf-8")
                self.assertIn("Sign in to management", page)
                self.assertNotIn("Private dashboard", page)
                self.assertNotIn(fixture.token, page)
                print("PASS native Schannel TLS 1.2, explicit ephemeral trust, unauthenticated sign-in page", flush=True)
            finally:
                fixture.close()


if __name__ == "__main__":
    unittest.main()
