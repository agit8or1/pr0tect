# Build 41 — verified development ISO (not RC1)

Distinct unsigned development ISO candidate derived from exact Build 40 (immutable authenticated artifact). Replaces only `ui.py`, `router.py`, and media version; retains the existing dashboard, boot trust, kernel and all other archive contents. Not a clean full-source rebuild.

## Management response-body timeout

A native Windows 10 client negotiated TLS 1.2 on Build 40, received HTTP headers and a tiny error body, but the normal login body stalled. DF probes showed a 1,400-byte path worked while 1,500-byte packets needed fragmentation. Exact dropping hop not established. No private client details published.

The [routed source regression](https://github.com/agit8or1/pr0tect/actions/runs/53182010056) passed all 26 tests and reproduced a 1,400-byte PMTU blackhole. Both scoped related feedback and listener-local 1,200-byte MSS restored complete login and authenticated dashboard. The existing TLS/authentication/update trust and management scope are preserved. [Windows Server native Schannel regression](https://github.com/agit8or1/pr0tect/actions/runs/53181824482) passed; actual Windows 10/11 desktop browser target evidence remains open.

Build qualification must verify exact base and final binary, both BIOS and non-Secure-Boot UEFI optical installs, full response lengths, TLS/authentication, dashboard and actual installed routed TAP path with 1,400-byte MTU and suppressed upstream PMTU feedback. Complete remaining exact-image gates and independent re-download before permanent publication. No authorized signed update package, no RC1 or production claim. Do not overwrite existing installations.

## Exact candidate checkpoint — 2027-01-01 UTC

[Build and installed-image run](https://github.com/agit8or1/pr0tect/actions/runs/53182436809) succeeded for pinned source [2798c10](https://github.com/agit8or1/pr0tect/commit/2798c101989c167188199830a022590e383750e6). Raw candidate artifact [18419279624](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18419279624), [SHA256SUMS-41](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18420280737), 1,113,587,712 bytes (1062.0 MiB), SHA-256 `a1b695c4f1d600a888b6e3e35028fc6dd8a055b4052167c09a123d830f75375b`. GitHub authentication required; ISO/checksum expire April 1, 2027 UTC. [Installed browser evidence](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18419357820) expires January 31 UTC. Source regression 53182436716 and progress consistency 53182436684 passed. Logs prove actual BIOS and non-Secure-Boot UEFI optical installs, disk readback, real authenticated TLS 1.2/1.3 and obsolete/CBC-only rejection, actual installed desktop/mobile intelligence UI, private management review guard, read-only guest agent, and full authenticated response over a 1,400-byte routed TAP path even with upstream PMTU feedback suppressed. The ISO upload digest matches the local checksum; independent artifact re-download also passed.

All eight exact-image workflows have passed. The independently downloaded binary and checksum match the pinned source and prior trust. Permanent prerelease publication and asset verification passed. No native Windows 10/11 desktop evidence, compatible signed update, RC1 or production claim.

## Eight exact-image qualification suites — all passed

- [BIOS/UEFI optical install, TLS and routed management](https://github.com/agit8or1/pr0tect/actions/runs/53182436809) — passed.
- [Independent re-download, embedded source and unchanged trust](https://github.com/agit8or1/pr0tect/actions/runs/53189034419) — passed.
- [Dual-NIC DHCP/static rollback and cold boot](https://github.com/agit8or1/pr0tect/actions/runs/53189034383) — passed.
- [Real IPv4 firewall/NAT/blacklist traffic](https://github.com/agit8or1/pr0tect/actions/runs/53189034382) — passed.
- [Default VGA keyboard and shutdown](https://github.com/agit8or1/pr0tect/actions/runs/53189034391) — passed.
- [Invalid update signature and unchanged slots](https://github.com/agit8or1/pr0tect/actions/runs/53189034371) — passed.
- [Report import, viewer denial and persistence](https://github.com/agit8or1/pr0tect/actions/runs/53189034438) — passed.
- [Installer cancellation and nonblank disk refusal](https://github.com/agit8or1/pr0tect/actions/runs/53189034367) — passed.

[Permanent publication run](https://github.com/agit8or1/pr0tect/actions/runs/53196003475) · [ISO](https://github.com/agit8or1/pr0tect/releases/download/os-build-41/pr0tect-os-41.iso) · [SHA256SUMS](https://github.com/agit8or1/pr0tect/releases/download/os-build-41/SHA256SUMS-41). The signed update trust remains unchanged; no matching signed update package is available. The lab evidence does not prove the user's native Windows 10/11 connection, full VPN interoperability, Secure Boot or production readiness.
