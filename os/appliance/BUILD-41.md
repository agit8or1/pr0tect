# Build 41 — verified development ISO

Distinct unsigned development ISO candidate derived from exact Build 40 (immutable authenticated artifact). Replaces only `ui.py`, `router.py`, and media version; retains the existing dashboard, boot trust, kernel and all other archive contents. Not a clean full-source rebuild.

## Management response-body timeout

A native Windows 10 client negotiated TLS 1.2 on Build 40, received HTTP headers and a tiny error body, but the normal login body stalled. DF probes showed a 1,400-byte path worked while 1,500-byte packets needed fragmentation. Exact dropping hop not established. No private client details published.

The [routed source regression](https://github.com/agit8or1/pr0tect/actions/runs/53182010056) passed all 26 tests and reproduced a 1,400-byte PMTU blackhole. Both scoped related feedback and listener-local 1,200-byte MSS restored complete login and authenticated dashboard. The existing TLS/authentication/update trust and management scope are preserved. [Windows Server native Schannel regression](https://github.com/agit8or1/pr0tect/actions/runs/53181824482) passed; actual Windows 10/11 desktop browser target evidence remains open.

Build qualification must verify exact base and final binary, both BIOS and non-Secure-Boot UEFI optical installs, full response lengths, TLS/authentication, dashboard and actual installed routed TAP path with 1,400-byte MTU and suppressed upstream PMTU feedback. Complete remaining exact-image gates and independent re-download before permanent publication. No authorized signed update package, no RC1 or production claim. Do not overwrite existing installations.

## Exact candidate checkpoint — 2027-01-01 UTC

[Build and installed-image run](https://github.com/agit8or1/pr0tect/actions/runs/53182436809) succeeded for pinned source [2798c10](https://github.com/agit8or1/pr0tect/commit/2798c101989c167188199830a022590e383750e6). Raw candidate artifact [18419279624](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18419279624), [SHA256SUMS-41](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18420280737), 1,113,587,712 bytes (1062.0 MiB), SHA-256 `a1b695c4f1d600a888b6e3e35028fc6dd8a055b4052167c09a123d830f75375b`. GitHub authentication required; ISO/checksum expire April 1, 2027 UTC. [Installed browser evidence](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18419357820) expires January 31 UTC. Source regression 53182436716 and progress consistency 53182436684 passed. Logs prove actual BIOS and non-Secure-Boot UEFI optical installs, disk readback, real authenticated TLS 1.2/1.3 and obsolete/CBC-only rejection, actual installed desktop/mobile intelligence UI, private management review guard, read-only guest agent, and full authenticated response over a 1,400-byte routed TAP path even with upstream PMTU feedback suppressed. The ISO upload digest matches the local checksum.

## Final qualification

All eight workflows passed for the released image. The [publication workflow](https://github.com/agit8or1/pr0tect/actions/runs/53196003475) verified the [release assets](https://github.com/agit8or1/pr0tect/releases/tag/os-build-41). Native Windows 10/11 testing and signed upgrades remain open. RC1 remains on hold.

- [Build 41 unsigned development ISO](https://github.com/agit8or1/pr0tect/actions/runs/53182436809)
- [Independent Build 41 GitHub readback](https://github.com/agit8or1/pr0tect/actions/runs/53189034419)
- [Build 41 dual-NIC network lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53189034383)
- [Build 41 real firewall and blacklist traffic](https://github.com/agit8or1/pr0tect/actions/runs/53189034382)
- [Build 41 default local VGA console](https://github.com/agit8or1/pr0tect/actions/runs/53189034391)
- [Build 41 invalid update signature rejection](https://github.com/agit8or1/pr0tect/actions/runs/53189034371)
- [Build 41 installed source report lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53189034438)
- [Build 41 installer disk safety acceptance](https://github.com/agit8or1/pr0tect/actions/runs/53189034367)
