# Build 37 — developer candidate, not yet released

[Candidate source and build workflow](https://github.com/agit8or1/pr0tect/commit/de707ec85ac27ce19f1996530b0965e992651ef9) · [candidate build/test run 53089121977](https://github.com/agit8or1/pr0tect/actions/runs/53089121977).

Build 36 remains the latest verified ISO until Build 37 completes exact-image testing, readback, independent download/checksum verification, and publication. Do not advertise a candidate or a CI-generated screenshot as a completed release.

## Changes

- Redesigned overview with network protection state, live reputation-event distribution, catalog counts, source health, navigation shortcuts and responsive layout. Counts come from observed data; no synthetic threat activity in the appliance.
- Added Threat intelligence navigation, categories and source filtering, installed NVD/CISA KEV offline snapshot metadata, local reputation and DNS-list state, passive inspection state, transparent non-integrated provider status, and rate-limited event table/filter. Unavailable is not zero. Catalog presence is checked through read-only SQLite schema access. Publication timestamp is not a successful sync timestamp.
- Added explicit public CISA KEV upstream metadata/digest comparison through a narrowly scoped, credential-free browser request, with bounded download, strict ID/count validation and a no-write result. This is a comparison only, not a database sync. Added bounded reviewed IPv4 text import into an Observe-mode configuration draft, which must pass the existing validation, preview and timed confirmation. The imported list is local operator material, not an automatically attributed subscription.
- Both the stable and development signed update manifests returned 404 at review time. The UI now treats absence of a manifest as no published signed channel rather than unqualified connection failure. Missing published package chunks and integrity failures still stop the update. The local uploader remains signature-gated, and the ISO link is separate. No signer/trust replacement or unsigned .p0u.

## Verification at candidate creation

Local Chromium source tests: all seven existing dashboard suites passed after correcting an obsolete VPN no-handshake-label assertion; two new intelligence regression suites passed (catalog availability, source/filter and event data, invalid/valid import, no policy write during import, CISA upstream mocked comparison, absent signed channel and responsive layout). The CISA comparison test used intercepted fixture data, not a live source request. The reviewed workflow builds from the pinned Build 36 ISO, compares replaced runtime entries and all untouched entries, then installs and exercises the actual image using BIOS and UEFI and captures installed-system screenshots. Results are pending at this checkpoint.

## Remaining limits

Actual provider integrations (Spamhaus DROP, AbuseIPDB, ThreatFox, URLhaus, ET, GeoIP) and scheduled durable source synchronization are not implemented by this candidate. The new UI labels them as unavailable, with no effect on policy. Both public signed update manifests are absent, so a compatible signed upgrade still cannot be delivered until a controlled signer and continuity are available. The owner has deferred signing until RC qualification. Do not require a reinstall of the owner's existing system. Full eleven-phase qualification and independent release review remain open.
