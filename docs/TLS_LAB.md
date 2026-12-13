# Private certificate lab

[Inventory commands](INVENTORY.md) · [P1 criteria](../ROADMAP.md#p1) · [Security](../SECURITY.md)

Use a disposable Linux lab and fictional profiles. From the repository root, prepare an isolated Python environment before running the TLS commands and tests.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
```

Follow the [administrator enrollment and profile review](INVENTORY.md#keep-an-inventory). In that authenticated session, issue a certificate for the approved Atlas hostname, record its public fingerprint, rotate and compare the new fingerprint.

```text
certificate portal
certificate portal --rotate
events portal
```

The local test issuer accepts names ending in `.example` or `.test` and the exact name `localhost`. Each tenant gets an independent test CA. Keep the private directory and all backups restricted to the lab OS owner. Only `trust.pem` contains the public root alone. Pass that file explicitly to a lab client. Never install this root in a system trust store. Leaf bundles and the issuer contain unencrypted private keys. They stay in owner-only files and are excluded from inventory exports and event records.

An active TLS service checks once per minute, alerts within seven days of leaf expiry and renews 30-day leaves. Offline workspaces refresh on demand. A new key pair and certificate must pass issuer, identity, validity, usage and key checks before the service replaces its on-disk bundle and switches contexts. Existing connections keep their context. A failed candidate raises a local event and the previous valid context stays available. The listener refuses new handshakes after expiry. A one-year test issuer requires a fresh lab before it expires.

To check a separately provisioned lab origin, use `probe portal --ca PATH` with the origin's public CA. It connects only to 127.0.0.1 on the declared HTTPS port and verifies the declared DNS identity. An incorrect identity or untrusted issuer produces an `upstream_identity_mismatch` event. Unreachable TLS endpoints produce `upstream_tls_unavailable`.

## Evidence

The December 13, 2026 run used Linux, Python 3.12.16 and cryptography 50.0.0. All 39 checks passed at the P1 implementation milestone. The [certificate tests](../scripts/test_certificates.py) use real loopback TLS sockets and disposable keys. An established connection echoed data before and after a rotation. A fresh handshake returned a different certificate. Malformed, wrong-name and untrusted replacements failed. The previous valid certificate survived a failed update and a restart. A simulated clock advanced into the renewal window, triggering the warning and automatic replacement. A separate test verified a matching origin and rejected a mismatched one.

The terminal exercise enrolled an administrator, approved the Atlas profile, saved its monitor policy, issued a certificate and added a viewer. A separate viewer login reproduced the named owner and monitor policy. The write attempt failed. The [two-tenant tests](../scripts/test_access.py) also used overlapping IDs and verified that a foreign session, a copied cache entry and a mismatched snapshot were rejected.

These are local automated checks. The independent second-operator walkthrough on the target lab, pilot approval and field use remain open.
