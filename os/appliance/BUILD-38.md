# Build 38 — unsigned development candidate (not promoted, not RC1)

Exact immutable candidate [source 0d8c46d](https://github.com/agit8or1/pr0tect/commit/0d8c46d5a04f92911ec3c2af81713966461eacaa); [build and optical installation run 53092963876](https://github.com/agit8or1/pr0tect/actions/runs/53092963876) completed successfully January 1, 2027 UTC.

- [Candidate ISO artifact](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18383704509): 922,943,488 bytes.
- [SHA256SUMS-38](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384266630): `aef172fc453cf57f6dde7934d569380051bf0a902248e22968a8bbd944ff016d`.
- [Actual installed browser screenshots](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384510823).
- GitHub sign-in required; ISO and checksum expire April 1, 2027 UTC; screenshot archive expires January 31 UTC. Not a permanent release attachment.

## Completed exact-build checks

Reviewed actual successful job logs: 45 source regression tests, five further update/intelligence tests, seven dashboard suites and offline navigation smoke. Both BIOS and non-Secure-Boot UEFI optical installs and exact disk readback, installed console enrollment/login, NIC selection/private scope, authenticated HTTPS, incorrect password and origin/CSRF rejection, cookie checks, dashboard API, read-only guest-agent discovery and denied guest-exec, installed Chromium threat snapshot/category controls, dashboard and mobile update navigation passed. Build job verified exact SHA-256 of Build 37 base, the three changed embedded files (dashboard.html, threat.py, operators.py), version 38, all untouched initramfs entries including trust.pem and final ISO readback. The candidate is derived from prior media, not a clean full-source build. No update package was created.

## Changes and limits

Compact operations dashboard and network/incident attention queue, Network/Security/Activity/NOC views, browser-local favorites/recents, collapsed navigation, mobile shortcuts and workstation-reported feed metadata. Read-only trust fingerprint diagnostics. The separate collector is not appliance-managed automatic sync, and its report does not apply policy. GeoIP reference and Suricata review utilities do not establish live GeoIP or IPS enforcement. All 43 redesign requirements and 40 scenarios require complete evidence; partial UI work does not close them.

## Additional qualification

- [Independent exact artifact re-download and source/trust comparison](https://github.com/agit8or1/pr0tect/actions/runs/53101485393): **passed January 1, 2027 UTC**; downloaded both ISO binaries and separate checksum, exact lengths and SHA-256 checked, three changed runtime files compared with pinned source, version verified, inherited trust bytes matched. Public key DER SHA-256 remains `cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593`.
- [Dual-NIC DHCP/static/cold-boot lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53101569439): both BIOS and UEFI passed real DHCP MAC-based assignment, static trial rollback, saved static setup and cold-boot restoration of WAN/LAN kernel addresses.
- [Real isolated firewall/NAT/reputation packet receipts](https://github.com/agit8or1/pr0tect/actions/runs/53101573258): UEFI passed actual default-deny, translated source/reply, Observe and Block event counters and independent endpoint receipts, then restored allow; BIOS also passed the same checks.
- [Default VGA optical installation and keyboard flow](https://github.com/agit8or1/pr0tect/actions/runs/53101578081): BIOS passed full keyboard flow, including hardware inventory, canceled setup and shutdown. UEFI passed default optical install/readback, enrollment/login, hardware inventory, arrow selection, management wizard cancellation, empty Enter and shutdown confirmation, but OCR read the final prompt as `press enter to pouer off`; final keypress and process exit were not exercised. Full UEFI VGA is not yet qualified. [Revised harness run](https://github.com/agit8or1/pr0tect/actions/runs/53107734689) accepts only the bounded spelling variant and still requires the actual shutdown prompt, Enter and zero exit status.
- [Invalid signature rejection and unchanged boot slots](https://github.com/agit8or1/pr0tect/actions/runs/53101582489): Both BIOS and UEFI passed invalid signature rejection with matching payload digest; stable boot record, kernel, initrd and inactive directory unchanged.
- [Installed metadata report, viewer denial and cold-boot persistence](https://github.com/agit8or1/pr0tect/actions/runs/53101888664): Both BIOS and UEFI passed real private HTTPS report import, unauthorized/origin rejection, normalization, conflicting import rejection, unchanged policy and trust, viewer denial and exact report persistence across cold boot and fresh session.

- [Eight serial installer cancellation/nonblank disk safety cases](https://github.com/agit8or1/pr0tect/actions/runs/53102033004): All eight cases passed: default and explicit cancellation and nonblank head/tail refusal on each firmware. Complete target disk SHA-256 unchanged in every case.

Build 37 remains the primary verified development download until additional candidate gates complete. Fresh disposable isolated blank disk only; do not replace or upgrade existing installations. Signing remains deferred, no compatible .p0u exists, no main or production promotion. Full live VPN/IDS/IPS, IPv6, HA, PPPoE, QoS, physical hardware/Secure Boot, signed upgrade and rollback, independent review and the remaining RC1 gates are open.
