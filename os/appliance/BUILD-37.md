# Build 37 — verified unsigned development ISO (not RC1)

[Candidate source and build workflow](https://github.com/agit8or1/pr0tect/commit/de707ec85ac27ce19f1996530b0965e992651ef9) · [candidate build/test run 53089121977](https://github.com/agit8or1/pr0tect/actions/runs/53089121977).

- [Raw Build 37 ISO](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765): **806,092,800 bytes (768.75 MiB)**.
- [SHA256SUMS-37](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230): `9a2f3c8094fe7780b003a0910da1b09c10c4ab1b1d1ec8e71171398a0b0835b6`.
- [Actual installed-system screenshots and evidence](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380968193).
- GitHub sign-in required; raw ISO retention ends April 1, 2027 UTC. This is an actual bootable installer file, not an ISO-generating script, public release attachment or update package.
- [Independent GitHub binary re-download](https://github.com/agit8or1/pr0tect/actions/runs/53089980150): **passed**. Verified exact ISO length/hash and separate checksum; compared embedded dashboard.html, ui.py, threat.py and version with pinned source and verified inherited trust byte-for-byte against Build 36. DER public-key SHA-256: `cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593`.

**Fresh, disposable blank lab disk only.** Not RC1. Do not replace your existing installation to obtain update compatibility.

## Changes

- Redesigned overview with network protection state, live reputation-event distribution, catalog counts, source health, navigation shortcuts and responsive layout. Counts come from observed data; no synthetic threat activity in the appliance.
- Added Threat intelligence navigation, categories and source filtering, installed NVD/CISA KEV offline snapshot metadata, local reputation and DNS-list state, passive inspection state, transparent non-integrated provider status, and rate-limited event table/filter. Unavailable is not zero. Catalog presence is checked through read-only SQLite schema access. Publication timestamp is not a successful sync timestamp.
- Added explicit public CISA KEV upstream metadata/digest comparison through a narrowly scoped, credential-free browser request, with bounded download, strict ID/count validation and a no-write result. This is a comparison only, not a database sync. Added bounded reviewed IPv4 text import into an Observe-mode configuration draft, which must pass the existing validation, preview and timed confirmation. The imported list is local operator material, not an automatically attributed subscription.
- Both the stable and development signed update manifests returned 404 at review time. The UI now treats absence of a manifest as no published signed channel rather than unqualified connection failure. Missing published package chunks and integrity failures still stop the update. The local uploader remains signature-gated, and the ISO link is separate. No signer/trust replacement or unsigned .p0u.

## Completed verification

Local Chromium source tests: all seven existing dashboard suites passed after correcting an obsolete VPN no-handshake-label assertion; two new intelligence regression suites passed (catalog availability, source/filter and event data, invalid/valid import, no policy write during import, CISA upstream mocked comparison, absent signed channel and responsive layout). The CISA comparison test used intercepted fixture data, not a live source request. The reviewed workflow builds from the pinned Build 36 ISO, compares replaced runtime entries and all untouched entries, then installs and exercises the actual image using BIOS and UEFI and captures installed-system screenshots. The exact build run completed successfully December 31, 2026 Eastern (January 1 UTC). Eighteen source regression tests, seven existing dashboard browser suites, and four further update and intelligence unit/browser tests passed. Both BIOS and non-Secure-Boot UEFI optical installation/readback, installed console, first-boot administrator enrollment and login, NIC selection, private management, real HTTPS sign-in, wrong-password/origin/CSRF and cookie checks, authenticated dashboard API, QEMU agent discovery and guest-exec denial, actual desktop dashboard/Threat intelligence controls and mobile update navigation passed. Final SHA-256 was rechecked after the VM tests. This ISO is derived from independently verified Build 36 media, not a clean full-source rebuild.

Additional exact-image qualification:
- [Dual-NIC DHCP/static lifecycle and cold boot](https://github.com/agit8or1/pr0tect/actions/runs/53090007594): passed BIOS and UEFI; actual DHCP lease, rejected duplicate MAC assignment, static trial rollback and cold-boot persistence checked with guest-agent kernel addresses.
- [Actual isolated packet receipt, default-deny/NAT and Observe/Block list enforcement](https://github.com/agit8or1/pr0tect/actions/runs/53090019502): passed BIOS and UEFI; isolated endpoint receipts and live counters verified default deny, allowed NAT, Observe/Block enforcement and restored allow on removal.
- [Default local VGA installer and CLI keyboard flow](https://github.com/agit8or1/pr0tect/actions/runs/53090045361): first UEFI attempt reached actual installer review then failed due to host Tesseract timeout. [Revised single-thread OCR and bounded retry](https://github.com/agit8or1/pr0tect/actions/runs/53090605977) is pending. No default VGA qualification yet.
- [Exact installed invalid update signature rejection, unchanged slots](https://github.com/agit8or1/pr0tect/actions/runs/53090457011): UEFI passed; BIOS pending at record time.
 
The new management-workstation collector, licensed GeoIP reference import and passive rules-preparation tools are follow-on source work, **not included in this immutable ISO**. See [Threat source management](THREAT-SOURCE-MANAGEMENT.md).

## Remaining limits

Actual provider integrations (Spamhaus DROP, AbuseIPDB, ThreatFox, URLhaus, ET, GeoIP) and scheduled durable source synchronization are not implemented by this candidate. The new UI labels them as unavailable, with no effect on policy. Both public signed update manifests are absent, so a compatible signed upgrade still cannot be delivered until a controlled signer and continuity are available. The owner has deferred signing until RC qualification. Do not require a reinstall of the owner's existing system. Full eleven-phase qualification and independent release review remain open.
