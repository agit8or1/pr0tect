<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="310">
</picture>

# pr0tect OS

**An x86-64 firewall and router operating system for legacy BIOS and UEFI appliances.**

**Upgrade warning.** Builds 33–43 retain an inaccessible signing authority. Keep existing installations intact. [Signing setup and release requirements](os/appliance/SIGNING.md)

**[Download pr0tect-os-43.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/pr0tect-os-43.iso)** · [SHA256SUMS-43](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/SHA256SUMS-43) · [Build 43 test evidence](os/appliance/BUILD-43.md) · [Current download index](os/downloads/README.md)

Latest standard-qualified development ISO: Build 43 — Permanent public development prerelease, published and asset digests verified [January 2, 2027 UTC](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Original authenticated [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18441448657) and [checksum](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18440963941) artifacts remain fallback until April 2, 2027 UTC. Installer for disposable blank lab disks only. No in-place update from Build 33 is available. [RC1 is on hold](os/RC1-SCOPE.md).

[Older Build 31 ISO (lab)](https://github.com/agit8or1/pr0tect/actions/runs/52999867397/artifacts/18344103505) · [Archived Build 25 ISO](https://agit8or1.github.io/pr0tect/) · [Build 30 native ISO (maintainer draft)](https://github.com/agit8or1/pr0tect/releases/tag/untagged-c7f236f1ac3ae56b44d0) · [Install](os/appliance/README.md) · [Screenshots](#os-screenshots) · [Roadmap](os/ROADMAP.md) · [Test evidence](os/appliance/EVIDENCE.md) · [Security](SECURITY.md)

</div>

<!-- BEGIN APPLIANCE DEVELOPMENT PROGRESS -->

## Development status

**RC1: 0/11 phases closed** · **11/53 tracked task groups verified** (20% by count, not effort)

`██░░░░░░░░`  23 in progress · 16 open · 3 blocked

Build 43 development image: **8/8 exact-image checks passed**; this does not qualify RC1.

[Full task list, progress and release blockers](os/DEVELOPMENT.md) · [Release gates](os/RC1.md) · [Latest ISO and checksum](os/downloads/README.md)

<!-- END APPLIANCE DEVELOPMENT PROGRESS -->

[![Build 37 actual installed network protection dashboard](docs/images/os/overview-37.png)](docs/images/os/overview-37.png)

*Actual Build 37 installed lab VM browser screenshot. [Threat intelligence and source health](docs/images/os/intelligence-37.png) · [Mobile Threat intelligence](docs/images/os/mobile-intelligence-37.png). Unavailable providers are explicitly marked, and the separate workstation collector is not packaged into this ISO.*

## Latest standard-qualified development ISO — Build 43

**[Download pr0tect-os-43.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/pr0tect-os-43.iso)** · [SHA256SUMS-43](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/SHA256SUMS-43) · [Permanent prerelease](https://github.com/agit8or1/pr0tect/releases/tag/os-build-43) · [Download index](os/downloads/README.md)

Size: 1,113,653,248 bytes. SHA-256: `161622c2ae34308a09f2d2fc00515b07ca3efb94b240fc09c6bb69609fbec157`. Exact source: [42df949](https://github.com/agit8or1/pr0tect/commit/42df94928d876ea822def7c9a490974253f99e47). All eight standard exact-image workflows passed. [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) · [Successful publication](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Permanent public development prerelease, published and asset digests verified [January 2, 2027 UTC](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Original authenticated [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18441448657) and [checksum](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18440963941) artifacts remain fallback until April 2, 2027 UTC. Unsigned installer for isolated blank lab disks only; no compatible signed update.

[Exact source and test evidence](os/appliance/BUILD-43.md). Both BIOS and non-Secure-Boot UEFI passed installation, disk readback, authenticated TLS 1.2/1.3, desktop/mobile Chromium, routed HTTPS, dual-NIC lifecycle, firewall/NAT/blacklist, VGA, signature rejection, report lifecycle and disk safety. Build 43 includes VPN credential preflight hardening and local OpenVPN enrollment. [Routed missing-credential rollback](https://github.com/agit8or1/pr0tect/actions/runs/53255246927) passed on both firmware paths with independent deny/allow receipts. [Isolated WireGuard authenticated traffic, default deny, explicit allow and revocation](https://github.com/agit8or1/pr0tect/actions/runs/53267188977) passed on both firmware paths. [Isolated fixed-peer OpenVPN authenticated traffic, default deny, explicit allow and replacement-certificate rejection](https://github.com/agit8or1/pr0tect/actions/runs/53279422267) passed on both firmware paths. Authenticated OpenVPN peer status, broader client interoperability and native Windows 10/11 desktop evidence remain open. [IPsec XFRM interface creation failed](os/appliance/BUILD-43.md) on both firmware paths; [Build 44 boot correction](os/appliance/BUILD-44.md) failed the installed BIOS capability assertion; Build 45 is reserved for dual-firmware diagnostic qualification. Build 43 is now the primary main-branch development download via [PR #29](https://github.com/agit8or1/pr0tect/pull/29).

## Build 42 — previous qualified development ISO

**[Download pr0tect-os-42.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-42/pr0tect-os-42.iso)** · [SHA256SUMS-42](https://github.com/agit8or1/pr0tect/releases/download/os-build-42/SHA256SUMS-42) · [Permanent prerelease](https://github.com/agit8or1/pr0tect/releases/tag/os-build-42)

Size: 1,113,653,248 bytes. SHA-256: `f7b1dd01b98340193a0a1066c7725b3230ff3c94f06ef49a9bb58929b096c4db`. All eight exact-image workflows passed. [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53203302389) · [Publication](https://github.com/agit8or1/pr0tect/actions/runs/53204195657). Unsigned installer for isolated blank lab disks only. Do not reinstall to recover signing.

[Exact source and test evidence](os/appliance/BUILD-42.md). Both BIOS and non-Secure-Boot UEFI passed actual installation, disk readback, authenticated TLS 1.2/1.3, obsolete/CBC-only rejection, desktop/mobile Chromium and routed HTTPS over a 1,400-byte path with upstream PMTU feedback suppressed. Dual-NIC, firewall/NAT/blacklist, default VGA, invalid signature, report lifecycle and disk safety passed separately. Native Windows 10/11 desktop evidence remains open.

## Build 40 — previous qualified development ISO

**[Download pr0tect-os-40.iso](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411891732)** · [SHA256SUMS-40](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411448564) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53164997682)

Size: 1,039,859,712 bytes (991.7 MiB). SHA-256: `4d736bf839c5bb17592a3c12162095e1f4b1259f396868eab1832a48c75c87d9`. GitHub sign-in required; artifacts expire April 1, 2027 UTC. All eight exact-image qualification workflows passed. [Permanent publication](https://github.com/agit8or1/pr0tect/actions/runs/53174363745) failed at GitHub release creation (HTTP 403); no permission or signing bypass attempted. At the time of Build 40, Build 38 was the permanent public fallback. Unsigned development installer for **isolated disposable blank lab disks only**. No compatible signed .p0u; preserve existing installations. Not RC1 or production.

[Exact source and test evidence](os/appliance/BUILD-40.md). Both BIOS and non-Secure-Boot UEFI passed installation, real TLS 1.2 and 1.3 HTTPS, rejection of legacy/CBC-only negotiation, desktop/mobile Chromium, dual-NIC DHCP/static rollback and cold boot, actual default-deny/NAT/blacklist traffic, VGA keyboard navigation, invalid update signature rejection, report authorization/persistence, and eight disk-safety cases. Windows 10/11 native-client testing remains an open RC1 gate. No appliance or main branch change.

## Build 38 — previous permanent public development prerelease

**[Download pr0tect-os-38.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/pr0tect-os-38.iso)** (922,943,488 bytes; 880.2 MiB) · [SHA256SUMS-38](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/SHA256SUMS-38) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53101485393)

SHA-256: `aef172fc453cf57f6dde7934d569380051bf0a902248e22968a8bbd944ff016d`. Permanent GitHub development prerelease assets; the original Actions artifacts expire April 1, 2027 UTC. Unsigned development installer, **fresh disposable blank lab disk only**. No compatible signed .p0u; do not overwrite existing installations. Not RC1 or the stable release.

[Exact source and test evidence](os/appliance/BUILD-38.md). Both BIOS and non-Secure-Boot UEFI passed optical install, disk readback, authenticated HTTPS and installed desktop/mobile browser checks, default VGA keyboard flow and clean shutdown, dual-NIC DHCP/static rollback and cold boot, actual IPv4 NAT/default-deny/reputation packet receipts, invalid update signature rejection with unchanged slots, private intelligence report persistence and viewer denial, and all eight serial installer cancellation/nonblank disk safety cases. [Final VGA qualification](https://github.com/agit8or1/pr0tect/actions/runs/53107734689). The independently downloaded image matches the pinned [source 0d8c46d](https://github.com/agit8or1/pr0tect/commit/0d8c46d5a04f92911ec3c2af81713966461eacaa) and inherited trust. This is derived media, not a clean full-source rebuild. Appliance-managed feed synchronization, live GeoIP/IPS, full VPN interoperability, operator redesign and remaining RC1 gates are open. [Actual installed browser screenshots](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384510823).

**Archived Build 37:** [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230) · [Evidence](os/appliance/BUILD-37.md).

**Archived Build 36:** [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18365023247) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18364918623) · [Evidence](os/appliance/BUILD-36.md).

## Build 30 guided setup

[Download Build 30 from GitHub Assets](https://github.com/agit8or1/pr0tect/releases/tag/untagged-c7f236f1ac3ae56b44d0) · [Verified re-download](https://github.com/agit8or1/pr0tect/actions/runs/52880854661) · [Operator notes](os/appliance/SECURITY-30.md)

Maintainer draft, 454,852,608 bytes. Select **Initial setup** for the network, DNS/DHCP and IP list wizards. Select **Help** for the searchable offline guide or console **16** for troubleshooting before browser access. The embedded disk passed a BIOS guest test for console help and routed HTTPS. 67 unit and six browser tests passed. Full installer and packet filtering qualification remain pending.

## Build 29 development checkpoint

**[Download the actual Build 29 ISO — maintainer draft](https://github.com/agit8or1/pr0tect/releases/tag/untagged-ed38d7367f8740d29849)** (454.8 MB; [verified GitHub re-download](https://github.com/agit8or1/pr0tect/actions/runs/52878212249)). Routed VPN HTTPS authentication and one-NIC DHCP temporary WAN recovery passed isolated guest tests. See [management setup and evidence](os/appliance/MANAGEMENT-29.md). Public Build 25 remains unchanged. Not RC1.


## Build 28 development checkpoint

**[Download the actual Build 28 ISO — maintainer draft](https://github.com/agit8or1/pr0tect/releases/tag/untagged-bdd97d30cb46fa109f80)** (454.8 MB; [verified GitHub re-download](https://github.com/agit8or1/pr0tect/actions/runs/52874062196)). Login as a repository maintainer. Not RC1; public Build 25 remains unchanged. [Build 28 evidence](os/appliance/ONBOARDING-28.md).

![Build 28 console, rendered from tested serial output](docs/images/os/console-28.png)

## Install in a lab

**[Download the Build 25 installer ISO](https://agit8or1.github.io/pr0tect/)** (81.1 MiB)

**Fresh install** — Open the [download page](https://agit8or1.github.io/pr0tect/), select **Download installer ISO**, then **Save pr0tect-os-25.iso** after SHA-256 verification. No Python, Git checkout or build tools required. The installer is reconstructed in the browser; a standalone GitHub release attachment is not published. For an isolated Proxmox VM, select SeaBIOS (legacy BIOS) or OVMF (UEFI), attach the ISO and put CD/DVD first. With OVMF use an EFI variables disk without pre-enrolled keys; this unsigned lab build does not support Secure Boot. After verified installation, detach the ISO and put the system disk first.

**Fresh lab installation** — Build 25 retains the Build 21 lab update key, but the new dual-firmware disk layout is only written by a fresh installer; an update bundle cannot retrofit BIOS boot. Create a new blank lab disk and preserve any existing disk backup. Earlier builds used different trust keys. Archived Build 21 and Build 19/20 downloads remain available.

**Local setup** — Installer defaults to the local console and No for disk writes. After creating your admin passphrase, choose option **9**; select WAN and LAN by their stable NIC ID, exact interface name or MAC address. Option **1** shows the detected interfaces and current addresses. DHCP WAN without a usable lease leaves a basic configured private LAN usable, with forwarding off; option **14** retries the lease. Option **3** starts private HTTPS management.

> [!WARNING]
> Lab use only. Boot in an isolated x86-64 VM with two separate network adapters and a blank disk. Installation erases the selected disk. The ISO is unsigned and local state is unencrypted. Keep production credentials and public uplinks out of this lab.

[Installation and recovery](os/appliance/README.md) · [Download details](os/downloads/README.md) · [Test evidence](os/appliance/EVIDENCE.md)

### What you can test

| Area | In the OS lab |
| --- | --- |
| Routing | Use the dedicated Interfaces page to assign WAN and LAN, inspect live physical adapters, configure VLANs and review multi-WAN priorities. |
| Firewall | Define zones, aliases and NAT rules. Preview changes and confirm a timed trial or roll back. |
| LAN and access | Review DHCP leases, DNS settings, WireGuard and management access. |
| Inspection | Explore sensor status, CVE tooling and selective coverage. Review recommendations before acting. |
| Migration | [Inspect pfSense or OPNsense XML offline](os/appliance/README.md#inspect-an-existing-firewall-before-installation). Check interface mapping, unsupported settings and rule order before applying a draft. |
| Recovery | Review pending changes, use a timed rollback, export encrypted network settings and confirm a trial boot from the console. |

### Management features

[Operator guide](os/appliance/README.md#operator-controls-on-the-development-branch) · [Appliance settings](docs/images/os/prefs-21.png)

- Enroll named administrators and LAN viewers at the console with individual authenticator codes.
- Set a site name, management time limits, refresh interval and alert thresholds.
- Track service failures, WAN health and authentication events. Acknowledge incidents, enable sound in the browser and export a local event snapshot.

### OS screenshots

The installer, console and NIC selection were captured from the actual Build 25 SeaBIOS VM. Management screens use synthetic interfaces, counters and an OPNsense test export. Select a view to open the full image.

| Installer | Local console |
| --- | --- |
| [![Build 25 installer confirmation](docs/images/os/installer-25.png)](docs/images/os/installer-25.png) | [![Build 25 numbered local console](docs/images/os/console-25.png)](docs/images/os/console-25.png) |

[![Actual WAN and LAN NIC picker, stable numbered devices and MAC addresses](docs/images/os/nic-selection-25.png)](docs/images/os/nic-selection-25.png)

[![Dedicated Interfaces page with live adapter inventory, WAN/LAN assignments, VLANs and related controls](docs/images/os/interfaces-25.png)](docs/images/os/interfaces-25.png)

| Firewall policy | Multi-WAN routing |
| --- | --- |
| [![Ordered zone rules with actions, schedules and logging](docs/images/os/firewall-21.png)](docs/images/os/firewall-21.png) | [![WAN priorities, reachability checks and static routes](docs/images/os/gateways-21.png)](docs/images/os/gateways-21.png) |
| **Migration review** | **Light theme** |
| [![Offline XML import and interface mapping](docs/images/os/migrate-21.png)](docs/images/os/migrate-21.png) | [![Interface counters and uplink rates in light mode](docs/images/os/light-21.png)](docs/images/os/light-21.png) |

| **Users and two-factor authentication** | **Alerts and acknowledgments** |
| --- | --- |
| [![Operator directory with roles and TOTP status](docs/images/os/people-21.png)](docs/images/os/people-21.png) | [![Local incidents and activity filters](docs/images/os/alerts-21.png)](docs/images/os/alerts-21.png) |

### OS roadmap

- **Validated in a VM** — BIOS and UEFI installation, updates, rollback, routing, firewall and NAT. See [recorded tests and limitations](os/appliance/EVIDENCE.md).
- **In development** — Continued DHCP renewal and optional LAN DHCP qualification, preview validation, expanded interface management and live uplink history. [Build from source](os/appliance/README.md#rebuild).
- **Field testing needed** — Hardware recovery, ISP failover, inspection coverage and feed freshness.
- **Before production** — Independent security review, production signing, high availability and operational qualification.

[RC1 readiness checklist](os/RC1.md) · [Full OS milestones](os/ROADMAP.md) · [OS source](https://github.com/agit8or1/pr0tect/tree/main/os/appliance) · [Engineering standards](docs/ENGINEERING.md) · [Contribute](CONTRIBUTING.md)

<a id="development-status"></a>

<details>
<summary>Legacy Gateway compatibility and historical progress</summary>

<a id="pr0tect-gateway"></a>

Existing Gateway installations still use the [legacy update channel](docs/UPDATE_CHANNELS.md). Keep their [installer](docs/TEST_INSTALL.md) and [operator guide](docs/OPERATIONS.md) separate from OS media. The table below tracks the [original Gateway plan](ROADMAP.md), not OS readiness.

<!-- generated:progress:start -->

| Roadmap | Dev | Test | Pilot ready | Production use |
| --- | ---: | ---: | ---: | ---: |
| **Full project (103 items)** | **98%** | **96%** | **0%** | **0%** |
| **Web pilot (66 items)** | **99%** | **98%** | **0%** | **0%** |
| [P1](ROADMAP.md#p1) · Service inventory and access (10) | 100% | 100% | 0% | 0% |
| [P2](ROADMAP.md#p2) · Web gateway and service policies (12) | 100% | 100% | 0% | 0% |
| [P3](ROADMAP.md#p3) · Threat intelligence and exposure history (8) | 100% | 100% | 0% | 0% |
| [P4](ROADMAP.md#p4) · Rule authoring and validation (11) | 100% | 100% | 0% | 0% |
| [P5](ROADMAP.md#p5) · Enforcement and recovery (11) | 100% | 100% | 0% | 0% |
| [P6](ROADMAP.md#p6) · Pilot operations and release review (14) | 98% | 92% | 0% | 0% |
| **Beyond the web pilot (37 items)** | **95%** | **91%** | **0%** | **0%** |
| [F1](ROADMAP.md#f1) · Remote access and authentication (5) | 95% | 90% | 0% | 0% |
| [F2](ROADMAP.md#f2) · Mail, DNS and voice (4) | 100% | 100% | 0% | 0% |
| [F3](ROADMAP.md#f3) · Other network services (4) | 100% | 100% | 0% | 0% |
| [F4](ROADMAP.md#f4) · MSP management and integrations (8) | 96% | 93% | 0% | 0% |
| [F5](ROADMAP.md#f5) · Deployment and availability (5) | 95% | 80% | 0% | 0% |
| [F6](ROADMAP.md#f6) · Optional intelligence exchange (4) | 100% | 100% | 0% | 0% |
| [F7](ROADMAP.md#f7) · Application profiles (4) | 75% | 75% | 0% | 0% |
| [F8](ROADMAP.md#f8) · Certificate management across services (3) | 100% | 100% | 0% | 0% |

Updated 2026-12-15 · [Method](docs/DEVELOPMENT_STATUS.md) · [Machine-readable status](docs/dev-status.json)

<!-- generated:progress:end -->

</details>

[MSP Reboot](https://mspreboot.com) · [More projects](https://github.com/agit8or1?tab=repositories)

## Security assurance

[![Security checks](https://github.com/agit8or1/pr0tect/actions/workflows/assurance.yml/badge.svg?branch=main)](https://github.com/agit8or1/pr0tect/actions/workflows/assurance.yml) [![Source security evidence](https://github.com/agit8or1/pr0tect/actions/workflows/msz-source-evidence.yml/badge.svg?branch=main)](https://github.com/agit8or1/pr0tect/actions/workflows/msz-source-evidence.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/agit8or1/pr0tect/badge)](https://scorecard.dev/viewer/?uri=github.com/agit8or1/pr0tect)

See the [secure development standard](SECURITY-ASSURANCE.md), [vulnerability disclosure policy](SECURITY.md), and [CI evidence](https://github.com/agit8or1/pr0tect/actions). Workflow badges report actual runs, not a guarantee of security or certification. Source SBOMs and attestations apply to their identified source snapshot, not separate release binaries.

