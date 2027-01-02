# Build 43 development ISO — eight standard qualification suites passed

All eight standard development ISO suites passed. Permanent public development prerelease, published and asset digests verified [January 2, 2027 UTC](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Original authenticated [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18441448657) and [checksum](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18440963941) artifacts remain fallback until April 2, 2027 UTC. No signed update or RC1 claim.

Pinned VPN source: [c0b5e07](https://github.com/agit8or1/pr0tect/commit/c0b5e072098fcbb82d40f5a2218713d280cfc333); [39 successful hosted source regression tests](https://github.com/agit8or1/pr0tect/actions/runs/53236917357). Build 43 derives from the exact Build 42 ISO (1,113,653,248 bytes, SHA-256 `f7b1dd01b98340193a0a1066c7725b3230ff3c94f06ef49a9bb58929b096c4db`) and replaces only the existing `tunnels.py`, `edge.py` and version entries. The derivation must compare every other archive entry and preserve the installed trust and boot chain. This is not a full reproducible source rebuild.

The candidate adds the accumulated fixed-peer VPN hardening: private atomic IKE credential staging, bounded reads, daemon readiness, authenticated local/remote SA identity matching, and OpenVPN certificate/key matching and expiry preflight. It does not establish broad VPN client or native Windows interoperability. The qualification workflow must pass both isolated optical installations, exact disk readback, installed TLS/HTTPS/browser checks, local OpenVPN certificate enrollment and repeat fingerprint, and routed HTTPS. A repeat public certificate fingerprint is not evidence of VPN authentication.

Independent exact artifact readback and all remaining standard exact-image network, traffic, VGA/serial safety, invalid-signature and report/persistence checks passed. [Routed missing-credential preflight failure and rollback](https://github.com/agit8or1/pr0tect/actions/runs/53255246927) has since passed with actual installed media and independent deny/allow receipts; external VPN interoperability remains open. Do not modify Build 42 or existing installations. No change to trust, release keys, update channels or main.

## Initial exact-image result — January 1, 2027 Eastern

[Build 43 optical installation and routed management run](https://github.com/agit8or1/pr0tect/actions/runs/53237479615) passed on BIOS and non-Secure-Boot UEFI. Job 164864770971 logs report exact disk readback, OpenVPN local certificate enrollment/repeat fingerprint, authenticated TLS 1.2 and 1.3, obsolete/CBC-only rejection, console and QEMU agent checks, management-only guard, desktop/mobile browser checks, and routed HTTPS with upstream PMTU feedback suppressed. Archive comparison preserved all untouched entries including `trust.pem`.

Exact candidate source `42df94928d876ea822def7c9a490974253f99e47`; ISO artifact 18441448657, checksum artifact 18440963941; 1,113,653,248 bytes; SHA-256 `161622c2ae34308a09f2d2fc00515b07ca3efb94b240fc09c6bb69609fbec157`. Authenticated artifact retention ends April 2 UTC. Independent readback and six additional installed-image suites have since passed (see below). At initial qualification, real VPN authentication, tunnel routing and external-client interoperability remained open; see supplemental WireGuard results below. Missing-credential rollback passed in the supplemental lab below.

## Final standard qualification — January 1, 2027 Eastern

- [Unsigned development ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615) — passed.
- [Independent GitHub readback](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) — passed.
- [Dual-NIC network lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53243130590) — passed.
- [Real firewall and blacklist traffic](https://github.com/agit8or1/pr0tect/actions/runs/53243130713) — passed.
- [Default local VGA console](https://github.com/agit8or1/pr0tect/actions/runs/53243130597) — passed.
- [Invalid update signature rejection](https://github.com/agit8or1/pr0tect/actions/runs/53243130587) — passed.
- [Installed source report lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53243130859) — passed.
- [Installer disk safety acceptance](https://github.com/agit8or1/pr0tect/actions/runs/53243130599) — passed.

Independent download verified both ISO binaries and checksum, five embedded source files and unchanged inherited update trust. Both firmware paths passed real NIC assignment and static rollback/cold boot, independent endpoint receipts for NAT/default deny and blacklist observe/block/restore, VGA keyboard navigation, invalid signature rejection with unchanged boot state, report authorization and persistence, and four unchanged-disk safety cases each.

**[Download pr0tect-os-43.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/pr0tect-os-43.iso)** · [SHA256SUMS-43](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/SHA256SUMS-43)

Size: 1,113,653,248 bytes. SHA-256: `161622c2ae34308a09f2d2fc00515b07ca3efb94b240fc09c6bb69609fbec157`. Exact source: [42df949](https://github.com/agit8or1/pr0tect/commit/42df94928d876ea822def7c9a490974253f99e47). All eight standard exact-image workflows passed. [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) · [Successful publication](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Permanent public development prerelease, published and asset digests verified [January 2, 2027 UTC](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Original authenticated [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18441448657) and [checksum](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18440963941) artifacts remain fallback until April 2, 2027 UTC. Unsigned installer for isolated blank lab disks only; no compatible signed update.

OpenVPN/IPsec authenticated peer traffic and broader external-client interoperability remain outstanding; local certificate enrollment and missing-credential rollback are not proof of peer authentication. Native Windows desktop and signed update qualification remain open. This is derived media, not a complete reproducible source rebuild.

## Supplemental exact-image VPN rollback — January 2, 2027 UTC

[Run 53255246927](https://github.com/agit8or1/pr0tect/actions/runs/53255246927) succeeded in both BIOS (job 164921512265) and non-Secure-Boot UEFI (job 164921511934). Both jobs independently downloaded the permanent Build 43 ISO, verified its SHA-256, performed optical installation and disk readback, and exercised authenticated management configuration trials. Missing IPsec and OpenVPN credentials were refused under both default-deny and explicitly allowed LAN-to-WAN policy. All eight protocol/policy/firmware cases verified committed policy and independent endpoint receipts after rejection. This verifies missing-credential rollback only; successful peer authentication, tunnel traffic, daemon-crash recovery, revocation, and external client interoperability remain open. No runtime or media changes.

## Supplemental exact-image WireGuard traffic — January 2, 2027 UTC

[Run 53267188977](https://github.com/agit8or1/pr0tect/actions/runs/53267188977) passed both BIOS (job 164959246296) and non-Secure-Boot UEFI (job 164959246506). Each job downloaded the permanent Build 43 ISO, checked its pinned SHA-256, installed from optical media and verified disk readback. An independent Linux WireGuard peer established an authenticated handshake with nonzero live traffic counters. VPN-to-LAN traffic was denied by default; an explicit rule enabled a separately observed application receipt. Replacing the peer identity revoked the old peer even with the allow rule retained; no application receipt was observed. All four logged milestones passed on each firmware path. This is isolated fixed-peer IPv4 Linux interoperability evidence, not proof of every client, tunnel topology, reconnect path or OpenVPN/IPsec authentication. No runtime, media, update trust or main change.
