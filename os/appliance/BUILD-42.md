# Build 42 — development candidate, additional exact-image checks pending

Derived from the exact, permanently published [Build 41 ISO](BUILD-41.md), replacing only dashboard.html and the media version. All other archive entries, including trust.pem, are preserved. This is not a clean full-source rebuild. Build 41 remains the latest qualified public download.

The Updates page now explains the legacy signing authority and compares a supplied public fingerprint locally with the installed fingerprint. Matching public fingerprints do not establish possession of the private key or authorize enrollment. Signing is deferred until RC qualification; no compatible signed upgrade exists for this trust cohort. No enrollment, new key, trust replacement or unsigned runtime update is requested or authorized by this checkpoint. Preserve existing installations.

## Exact candidate checkpoint — January 1, 2027 UTC

- Initial [run 53199695193](https://github.com/agit8or1/pr0tect/actions/runs/53199695193) failed because the browser test attempted to click the fingerprint comparison after navigating away from Updates. The harness now exercises the comparison while the Updates pane is visible, before switching to Local package and Interfaces. Both mismatch and match assertions remain required.
- Corrected [run 53201120700](https://github.com/agit8or1/pr0tect/actions/runs/53201120700) **passed** at pinned [source 8961abda](https://github.com/agit8or1/pr0tect/commit/8961abda297da7553a7af9ca1e37f134bd4fc449). Logs verify actual BIOS and non-Secure-Boot UEFI optical installation, disk readback, real TLS 1.2/1.3 authenticated HTTPS, obsolete/CBC-only rejection, restricted QEMU guest agent, installed Chromium/mobile UI and fingerprint comparison, management-only review guard and complete routed HTTPS over a 1,400-byte path with upstream PMTU feedback suppressed.
- Candidate ISO: [artifact 18425929523](https://github.com/agit8or1/pr0tect/actions/runs/53201120700/artifacts/18425929523), 1,113,653,248 bytes. SHA-256: `f7b1dd01b98340193a0a1066c7725b3230ff3c94f06ef49a9bb58929b096c4db`. [SHA256SUMS-42](https://github.com/agit8or1/pr0tect/actions/runs/53201120700/artifacts/18426453253), 84 bytes; checksum-file SHA-256 `c4c79b79d8eb19426bc4579756fc0db11b9c25302048eef75344d8ef0ed65fe0`. Artifact metadata agrees with the build log. Authentication required; retention ends April 1, 2027 UTC. [Installed UI evidence](https://github.com/agit8or1/pr0tect/actions/runs/53201120700/artifacts/18427615089) expires January 31, 2027 UTC.
- Candidate source regression [53201815194](https://github.com/agit8or1/pr0tect/actions/runs/53201815194) and follow-on qualification harness source regression [53203302302](https://github.com/agit8or1/pr0tect/actions/runs/53203302302) passed. These are source checks, not additional exact-image qualification suites.

## Additional qualification

All seven follow-on runs use qualification harness commit [31c372d](https://github.com/agit8or1/pr0tect/commit/31c372dfda541e488335c03ec0b2942ecb4ee760). Two of the eight total exact-image suites are now verified (build and independent readback); the other six have not yet been verified:

- [Independent binary/checksum download, embedded source and inherited trust](https://github.com/agit8or1/pr0tect/actions/runs/53203302389) — **passed**; job 164755165248 independently verified both ISO binaries, checksum, embedded dashboard/ui/router source and unchanged trust.
- [Dual-NIC DHCP/static rollback and cold boot](https://github.com/agit8or1/pr0tect/actions/runs/53203302416)
- [Real IPv4 firewall/NAT/blacklist traffic](https://github.com/agit8or1/pr0tect/actions/runs/53203302433)
- [Default VGA keyboard and shutdown](https://github.com/agit8or1/pr0tect/actions/runs/53203302491)
- [Invalid update signature and unchanged slots](https://github.com/agit8or1/pr0tect/actions/runs/53203302365)
- [Report authorization and persistence](https://github.com/agit8or1/pr0tect/actions/runs/53203302469)
- [Installer cancellation and nonblank disk refusal](https://github.com/agit8or1/pr0tect/actions/runs/53203302385)

Do not advance the latest-download index or publish a qualified Build 42 release until all eight exact-image suites pass, the independent checksum and trust comparison is confirmed, and publication is verified. Native Windows 10/11 desktop, signed upgrade continuity, all remaining RC1 gates and independent review remain open. No appliance, main or production deployment change is part of this checkpoint.
