# Build 25 — lab network and firmware validation · 30 December 2026

Development checkpoint, not RC1. [Download](../downloads/README.md) · [SHA-256](../downloads/SHA256SUMS-25).

- Final ISO SHA-256: `ecc8669ac6e60f044023f84586fcfd804a884c6090ad9b1d68bf4567c279f7cf` (85,037,056 bytes). The optical catalog contains BIOS and UEFI entries; the installed raw MBR embeds a pinned i386-pc GRUB core before the FAT ESP.
- Local appliance suite: 54 tests passed, including disk scanner, menu IDs, MAC selection, offline forwarding policy, and preserved same-role configurations. Python compilation, shell syntax, and four local Chromium UI scenarios passed; the six preview tests passed.
- Actual isolated i440fx/SeaBIOS, VirtIO Block, two VirtIO NICs and named QGA channel: installer completed image readback; after ISO removal enrolled administrator and logged in. The menu was verified in order 0–14. Adapter ID 1 selected eth0; attempting ID 1 for LAN was rejected; ID 2 selected eth1. Dotted LAN netmask worked.
- With no WAN DHCP server, actual eth1 retained 192.168.10.1/24 and eth0 had no fabricated WAN address, and forwarding was off. Retry against a loopback-only DHCP fixture completed DISCOVER/REQUEST, yielding 192.0.2.15/24. Reselection by MAC and static WAN 192.0.2.20/24 via 192.0.2.1 committed with the same private LAN. Reboot restored both addresses and gateway. QGA ping and network inventory succeeded; arbitrary guest-exec was rejected. Private LAN HTTPS returned 401 to an unauthenticated request.
- Actual q35/SeaBIOS graphical installer: default local console, cancellable consent with zero disk blocks written, progress scan and Yes installation with full image readback. Initial parallel installed-VM test processes exited unexpectedly; repeated serial boot passed as above. A sequential rerun completed installed-disk local graphical enrollment, ordered menu, NIC IDs 1 and 2, static WAN/LAN, and QGA-confirmed actual addresses. An OCR-only harness mismatch on the text “IPv4” was corrected and retested. The same installed disk then booted under OVMF with the saved static addresses. The final ISO also reached the OVMF graphical installer; default No left the blank disk untouched.
- The installer scanner is read-only and checks exactly the prefix and tail used previously. Its build uses the local Debian 13 C toolchain and static libc; no reproducible artifact provenance or production signing is claimed. The released ISO embeds the exact scanner source built and tested from PR head `ebac5443862ebd17e242a7e65330ab5655047769`. A subsequent source-only clarification adds explicit read-length bounds for Ubuntu GCC fortification; it is tested by CI and will enter the next image, not represented as part of the binary in Build 25. POSIX read already bounds the result by the requested size.
- Further live LAN service regression: an independent loopback Ethernet DHCP client sent DISCOVER/REQUEST and received OFFER/ACK in 192.168.10.100–110, correct /24 mask, gateway and DNS 192.168.10.1. This test uses an isolated QEMU socket network without a competing DHCP server.
- Actual [installer](../../docs/images/os/installer-25.png), [console](../../docs/images/os/console-25.png), and [NIC picker](../../docs/images/os/nic-selection-25.png) from the graphical SeaBIOS tests. The [overview](../../docs/images/os/overview-25.png) and [interfaces](../../docs/images/os/interfaces-25.png) images use explicitly synthetic lab telemetry.
- The network regression is captured as `network_smoke.py` with a loopback-only DHCP fixture. Existing full A/B upgrade and broader hardware gates remain open.
- The old local download history test cannot execute in a source-only scratch copy without Git history; verify CI on the actual repository. The 21 final ISO chunks match their Git blob hashes. Both signed packages 25 and 26 passed Ed25519 header signature, length and payload-digest verification. Build 26 is not publicly offered; full A/B upgrade validation remains a release gate. Live publisher verification remains pending until the GitHub page deploys.

# Build 21 — development validation · 30 December 2026

Pre-RC1 lab media; no production certification. [ISO download](../downloads/README.md) · [Checksum](../downloads/SHA256SUMS-21).

- 48 appliance unit tests passed. Python compilation and shell syntax checks passed. Browser regressions covered actual management UI navigation, interface status, draft preservation, refresh, desktop/mobile layout, dark/light themes and no write on navigation.
- Actual local-console QEMU/OVMF test on the initial Build 21 candidate verified the local default, VirtIO SCSI target, Enter-to-cancel with zero writes, explicit Yes installation, full installer image verification, local disk boot and lowercase passphrase enrollment. The final installer uses the same installation logic with refreshed ANSI presentation. Exact final disk payload digest was verified before the installed-system test.
- Final packaged installed system booted and accepted enrollment/login. On an isolated QEMU network with a loopback-only synthetic ISP offering a complete DHCP lease, WAN DHCP obtained 192.0.2.15/24 and gateway 192.0.2.1. Static WAN 192.0.2.20/24, gateway 192.0.2.1, LAN 192.168.10.1/24 were then applied and kept. Read back the final raw disk configuration to verify persisted addresses and distinct adapter assignments.
- Final image detected the named VirtIO guest channel, responded to QEMU guest ping and returned the actual DHCP address through the network inventory RPC. Guest-exec was refused. The agent is restricted QGA protocol compatibility, not full upstream qemu-ga.
- Private LAN HTTPS was reachable using its configured Host; unauthenticated requests were rejected. The wrong Host was rejected as well. The earlier restricted SLIRP test omitted the gateway option and was correctly rejected; production DHCP validation was not weakened.
- Both signed lab bundles verified with the new public key, and payload digests and versions matched. Only the final installer is publicly offered. Build 19 and earlier have a different trust chain.
- All 21 ISO fragments matched their computed local Git blob hash; Chromium assembled, saved and verified the complete ISO using the same downloader with loopback fixture fragments. Final ISO SHA-256: `ff0b5e694efbb7ce101f7e58ba4af9c79fdcd0c34f136ed9210def944f5b8093`.
- Updated screenshot captures use synthetic telemetry: [overview](../../docs/images/os/overview-21.png), [interfaces](../../docs/images/os/interfaces-21.png), [light theme](../../docs/images/os/light-21.png).
- Final exact ISO booted to the local graphical installer; default No wrote zero blocks. The final installed disk then booted automatically to local graphical login and displayed the previously saved WAN/LAN/gateway after authentication, verifying restart persistence. [Installer capture](../../docs/images/os/installer-21.png) · [Console capture](../../docs/images/os/console-21.png).
- Remaining gates include a complete final-image installation write retest, live LAN DHCP clients, physical hardware, firmware/Secure Boot, real ISP failure/renewal, production signing and independent security review.

# Build 19 development validation · 30 December 2026

The [current browser download](../downloads/README.md) and optional Build 20 same-feature update use a new lab signing key. They are not compatible with the historical Build 17 signing trust. No production signing key or customer appliance was used. No production or RC1 qualification is claimed.

- 37 appliance unit tests passed; Python compilation and shell syntax checks passed. The physical adapter inventory test checks missing driver attributes and absent address-query results.
- Chromium exercised mobile and desktop navigation, interface inventory and VLAN controls, WAN charts, refresh/draft preservation, settings, alert acknowledgment and read-only controls. Both pfSense and OPNsense import fixtures passed. The separate offline report made zero requests.
- Build 19 and Build 20 update signatures verified against the new public key. Payload digests, numeric versions and exact dashboard/router bytes matched. All uploaded installer/update fragments matched their local Git blob hashes. See [checksums](../downloads/SHA256SUMS-19).
- The actual installer completed its verified disk write under isolated QEMU/OVMF. The first post-install login trial exited unexpectedly before the console menu; a repeat passed offline installation, authenticated settings, owner protection, forged-update rejection, trial rollback, update commit and replay refusal. This was not a physical hardware or SeaBIOS test.
- The interface page reports driver-provided metrics when available. Physical hardware, address changes under load, IPv6/PPPoE, independent security review, signed ISO and release-specific SBOM/provenance remain unqualified. See [RC1 gates](../RC1.md).

## Pre-RC1 source changes (not packaged)

The setup guide, observed device table, and structured packet log are development-only; they must be validated in a new packaged image before being advertised as installed capabilities. The new browser regression uses isolated synthetic state and checks no configuration write, mobile layout, read-only guidance, sorting and untrusted log text.

# Build 17 validation · 30 December 2026

[Media checksums](../downloads/SHA256SUMS) · [Operator guide](README.md) · [Appliance source snapshot](https://github.com/agit8or1/pr0tect/commit/dfcc7a4cfc2f91b96465d712de957ba82849e43d)

## Verified in isolation

- 26 unit tests and three engineering tests passed. Python compilation and shell syntax checks passed. Chromium exercised dashboard refresh, mobile layout and both synthetic XML fixtures. Offline review made no network requests. Tests covered malformed XML, duplicates, omitted credentials and withholding unsupported filter sets.
- Checked the Ed25519 update signature, size, digest and version. A modified package failed verification. Installed to a blank 1 GiB VirtIO disk using QEMU q35 and OVMF. Compared installed kernel and initramfs with the signed payload and checked embedded DHCP binaries and source archives.
- Upgraded Build 15 over certificate-pinned HTTPS. A wrong console password was rejected. Booted Build 17 in slot B and confirmed KEEP.
- Tested reservations, LAN and upstream DNS, WAN DNS denial, outbound NAT, off-link routing, inbound forwarding, denial and logging. A matching web alert fired, the unrelated Linksys example stayed out, and timed blocking and manual clearing worked.
- Chromium exited during the combined backup test. A separate packaged VM run passed encrypted backup and draft restore. Applied and rolled back a pfSense draft, then confirmed an OPNsense draft with a second WAN and route.
- A separate pre-final DHCP run with the same binaries obtained a WAN lease and relayed a VLAN 30 lease after correcting delivery to unconfigured clients. This was a synthetic ISP.

## Open gates

The BusyBox length check and DHCP relay changes are local patches pending independent review. Build warnings include string truncation and indentation diagnostics. Test with real sanitized exports, hardware NICs, power interruptions and real ISP failover before considering wider use. No customer network was modified. No production key, Secure Boot qualification or independent certification.

# Historical results

# Build 15 validation · 30 December 2026

The application snapshot is da7f2c3cf48f0a719e1190f9bb2e196346822097 on feature/os-offline-preview. The host timer and documentation followed separately. No release, customer deployment or independent certification.

## Images

    60d555ae8cd5a08c22dc41d0eefa70b23bca7c54cb6fb446a5a783319f8d7a8e  pr0tect-15.p0u
    6796f28049804e8938de91b8007442195925a5209694245c71305ae7d80fb99a  pr0tect-os-15.iso

The ISO is unsigned. The package uses the existing lab Ed25519 key. A negative build test with the production profile and lab key stopped before producing a bundle. No production credential was used.

## Verified in this workspace

- The build used authenticated Debian indexes and pinned package inputs. The Suricata 8.0.9 binary, Unbound, public key and application files were checked against the installed slot. The runtime archive listing contained no dnsmasq binary. Debian tracks the previous [Suricata](https://security-tracker.debian.org/tracker/source-package/suricata) and [dnsmasq](https://security-tracker.debian.org/tracker/source-package/dnsmasq) package issues. The newer Suricata stack includes sid dependencies on the trixie base. Full dependency assurance is outstanding.
- Python compilation, shell syntax, 23 appliance tests and 3 repository engineering tests passed. Chromium passed refresh and mobile checks. A browser renderer crashed during a concurrent full run. A clean repeat passed the configuration, mobile and network flow checks.
- QEMU q35 with OVMF installed the final ISO onto a blank disposable VirtIO disk. Installer readback, signed header, volume boot catalog and payload verification passed. The installed kernel and initramfs matched the signed payload byte for byte. A separate Build 13 disk rejected an incorrect console password, accepted the certificate-pinned authenticated HTTPS update, booted Build 15 in slot B and committed with KEEP.
- Final runtime with isolated peer VMs passed configuration confirmation and rollback, 12 mobile tabs, static DHCP reservation, lease display, LAN host records, upstream resolution, WAN DNS denial, outbound NAT, a selected off-link path, inbound forwarding and a denied TCP flow. The primary WAN separately obtained a DHCP lease on the isolated fixture and a VLAN 30 client received a relayed lease. Upstream DNS and external DHCP servers ran on isolated peer VMs.
- The monitor sampled a reachable off-link fixture assigned inside the test network and an unreachable path on the restricted backup. The two links accumulated opposite health scores. The kernel accepted weighted defaults and connection mark rules. No real public ISP was contacted or failed over.
- The model voted 2/3 for review. Only the matching web template produced an alert. The unmatched Linksys template was omitted. A generated block interrupted the test connection. Manual clearing restored access. In a second run after reboot, a fresh guard blocked the request and connectivity returned automatically without clearing the set. The successful retest was 128 guest seconds after activation.
- The dashboard downloaded an encrypted configuration and decrypted it into a draft. A separate guest staged a standby configuration without forwarding. After reboot, console confirmation promoted it. A viewer could read status and the supervisor rejected a configuration write. TOTP passed a known vector and replay test. Physical authenticator enrollment remains untested.
- All 25 NVD annual files from 2002–2026 matched their size and SHA-256 metadata. A streaming SQLite import committed 456,182 records. An unchanged refresh preserved the count. A synthetic failure rolled back a multi-year transaction. A separate signed synthetic template projected successfully and altered input was rejected. Inventory tests used a local Debian package database fixture. The host service and timer passed systemd-analyze verify. The timer was not installed on an external management host.

## Production hold

- Keep the optional WAN DHCP client off. Debian lists [BusyBox CVE-2026-88833](https://security-tracker.debian.org/tracker/CVE-2026-88833). Local DHCP and relay still run with elevated permissions. No security exception was granted. Reassess the full runtime and replace or fix affected components before any production use.
- No automated endpoint fleet collection or trusted commercial signature source. The host verifies signed templates. A UI administrator controls drafts. Exact reported versions are required for projection. Existing approvals need manual refresh. The model ranks TCP service observations. Event replay does not determine exploitability. No broad autonomous blocking or packet-level replay validation.
- Prove secondary-WAN return paths under conflicting routes and simultaneous link failure. Validate long leases, sustained throughput, attack resistance, crash recovery and clock reliability.
- Standby promotion needs manual fencing. No state replication, quorum or seamless HA. The boot volume is plaintext. Session roles and console TOTP do not provide named web accounts or web MFA.
- Dedicated physical acceptance, approved production signing infrastructure, Secure Boot validation, independent review and authorized release remain open.
