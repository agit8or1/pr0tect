# Private certificate lab

[Inventory](INVENTORY.md) · [P1 criteria](../ROADMAP.md#p1) · [Security](../SECURITY.md)

The [inventory](INVENTORY.md) binds test certificates to reviewed service names and operator permissions.

The local test issuer accepts names ending in `.example` or `.test` and the exact name `localhost`. Each tenant gets an independent test CA. Keep the private directory and all backups restricted to the lab OS owner. Only `trust.pem` contains the public root alone. Pass that file explicitly to a lab client. Never install this root in a system trust store. Leaf bundles and the issuer contain unencrypted private keys. They stay in owner-only files and are excluded from inventory exports and event records.

An active TLS service checks once per minute, alerts within seven days of leaf expiry and renews 30-day leaves. Offline workspaces refresh on demand. A new key pair and certificate must pass issuer, identity, validity, usage and key checks before the service replaces its on-disk bundle and switches contexts. Existing connections keep their context. A failed candidate raises a local event and the previous valid context stays available. The listener refuses new handshakes after expiry. A one-year test issuer requires a fresh lab before it expires.

The upstream identity check connects only to loopback on the declared HTTPS port and verifies the declared DNS identity. An incorrect identity or untrusted issuer produces an `upstream_identity_mismatch` event. Unreachable TLS endpoints produce `upstream_tls_unavailable`.

## Evidence

The December 13, 2026 run used Linux, Python 3.12.16 and cryptography 50.0.0. All 39 checks passed at the P1 implementation milestone. The [certificate tests](../scripts/test_certificates.py) use real loopback TLS sockets and disposable keys. An established connection echoed data before and after a rotation. A fresh handshake returned a different certificate. Malformed, wrong-name and untrusted replacements failed. The previous valid certificate survived a failed update and a restart. A simulated clock advanced into the renewal window, triggering the warning and automatic replacement. A separate test verified a matching origin and rejected a mismatched one.

The terminal exercise enrolled an administrator, approved the Atlas profile, saved its monitor policy, issued a certificate and added a viewer. A separate viewer login reproduced the named owner and monitor policy. The write attempt failed. The [two-tenant tests](../scripts/test_access.py) also used overlapping IDs and verified that a foreign session, a copied cache entry and a mismatched snapshot were rejected.

These are local automated checks. The independent second-operator walkthrough on the target lab, pilot approval and field use remain open.

## Certificate inventory

The [certificate registry](../pr0tect/identity.py) accepts public PEM and DER X.509 certificates attached to any service profile in the tenant. It records the protocol and optional listener port, administrator-declared role, issuer, subject, DNS and IP names, extended key usage identifiers, validity and SHA-256 fingerprint. A replacement retains the previous distinct fingerprint, including after the same certificate is recorded again. The tenant-wide view sorts by expiry and distinguishes not-yet-valid, expired, seven-day critical and thirty-day renewal windows.

The same registry can represent mail, directory services, databases, VPNs, remote desktop, HTTPS, client identities, issuers and signing certificates. A registry entry records supplied evidence. It does not prove the service presented the certificate, verify its purpose, decrypt traffic or deploy a key. No active network discovery is involved.

The [read-only registry](../pr0tect/registry.py) and report work with the Python standard library. Import and TLS operations use the cryptography package. The offline tenant report lists tracked certificates in expiry order with their fingerprints. The dashboard separately labels the certificate loaded by the gateway, the origin leaf from the last verified TLS handshake and public documents supplied for inventory only. A failed upstream identity check clears the last verified leaf. Expiry warnings use remaining validity only. They cannot establish revocation status.

A separate December 13, 2026 Linux check used OpenSSL 3.5.10 to issue an RSA-2048 leaf with two DNS names under an ephemeral CA. Both SMTP submission and IMAPS inventory records matched the OpenSSL fingerprint, flagged five days of validity as critical and left deployment and verification unknown. The HTTPS identity passed the DNS and issuer checks. A mismatched private key failed to replace it. No mail connection or certificate deployment took place.

## HTTPS termination

The loopback gateway can present an operator-managed PEM chain and private key instead of a leaf issued by the private test CA. New candidates undergo a key match and an in-memory TLS handshake against the configured DNS name and issuer bundle. Upstream TLS uses an independent trust configuration. The listener checks for replacements once a minute. Failure retains the active context until expiry. Established connections keep their original context. Private key files require restrictive owner access and are never placed in the registry.

The external issuer is responsible for renewing and replacing the source files. Public ACME automation, revocation checks, client certificate deployment, non-HTTP service adapters and general-purpose TLS interception remain outside this build. A restart needs a valid external identity on disk.
