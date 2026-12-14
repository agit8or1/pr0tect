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

## External renewal and rollback

On December 13, 2026 the [five external identity checks](../scripts/test_external_tls.py) passed on Linux with Python 3.12 and OpenSSL 3.5.10. An independent local OpenSSL process issued a disposable root, two versions of an intermediate and two server keys for a test name. The [gateway under test](https://github.com/agit8or1/pr0tect/commit/3df549105e6988e0aa5c6251332e4568b72e8c29) used two Linux workers and a separate loopback HTTPS origin.

| Check | Observed result |
| --- | --- |
| Public inventory | SMTP submission, LDAPS, RDP, an IPsec client and a signing identity appeared only in the owning workspace. A DER replacement for a PEM record kept the prior fingerprint across repeat imports. Trust and deployment remained unknown. |
| Live replacement | Both workers changed from leaf A to B, then accepted a reissued intermediate with the same leaf. Restoring the original valid files returned service to A. Four existing HTTP/1.1 and HTTP/2 sessions remained usable. New connections showed the expected leaf. |
| Failure and recovery | A mismatched key left A active. A replacement worker served A from the supervisor while the source files were inconsistent. Both workers accepted the repaired B. The supervisor closed its sealed files on shutdown. |
| Candidate rejection | Missing, reversed, duplicate and unrelated chain entries failed. A failed audit transaction also left the previous revision in service. A direct return to the preceding revision recorded the rollback. |
| Trust and expiry | An invalid trust file failed. An updated trust bundle changed the revision even with an unchanged leaf. At the simulated expiry of the intermediate, both the single gateway and worker contexts refused new handshakes with a still-current leaf. |

The gateway accepts one leaf followed by its issuers in order, with at most 16 supplied certificates. It checks signatures, validity, intermediate CA status and key correspondence before verifying a handshake against the separate trust bundle. Expiry warnings and the cutoff for new handshakes follow the earliest expiry in the supplied chain. Reload history includes the prior and current leaf fingerprints, certificate count and expiry dates. An immediate reversal of the last accepted chain and trust change is marked in that process's history.

The [supervisor](WORKERS.md#connection-and-policy-ownership) keeps one verified revision available in sealed memory files. A rollback requires the operator to restore an earlier still-valid set of source files. The same checks apply again. No persistent backup of a key is created by this mechanism. A full supervisor restart requires valid source files. These checks exercised the HTTPS listener only. Protocol-specific key distribution, mutual TLS and STARTTLS still need independent tests.

## Protocol handoff

The [disposable certificate exercise](../pr0tect/tls_delivery.py) creates a new isolated issuer and two identities per preview. An administrator must release the exact preview within five minutes. The handoff is limited to a local endpoint and client in the same lab process. It records the service, profile revision, operator, protocol, client label and approval digest. No key material is included in events. Previewing a certificate does not verify a listener.

The December 14 [protocol tests](../scripts/test_tls_delivery.py) verified both peer certificates and an application exchange before reporting success.

| Fixture | Transport | Evidence |
| --- | --- | --- |
| HTTPS | Direct mutual TLS | Pinned client and server, GET and HTTP 204 |
| SMTP | STARTTLS followed by mutual TLS | Greeting, EHLO, explicit upgrade and new EHLO |
| IMAP | Encrypted TCP pass-through | Mutual endpoint authentication and NOOP acknowledgment |
| POP3 | Encrypted TCP pass-through | Mutual endpoint authentication and QUIT acknowledgment |

All four fixtures rejected a different client certificate signed by the same issuer and a mismatched server fingerprint. A viewer, expired approval, replaced preview, replay and changed service revision were rejected. The pass-through relay does not access decrypted data. These checks say nothing about certificates on customer equipment, unsupported protocols or third-party trust stores. The exercise does not change machine trust or distribute keys to remote agents.
