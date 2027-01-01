<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="310">
</picture>

# pr0tect OS

**An x86-64 firewall and router operating system for legacy BIOS and UEFI appliances.**

**[Download latest development ISO — Build 37](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765)** · [SHA256SUMS](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230) · [Build 37 test results](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/os/appliance/BUILD-37.md) · [Install](os/appliance/README.md#hardware-and-deployment) · [Screenshots](#os-screenshots) · [Roadmap](os/ROADMAP.md) · [Test evidence](os/appliance/EVIDENCE.md) · [Security](SECURITY.md)

</div>

[![Actual installed Build 37 dashboard](https://raw.githubusercontent.com/agit8or1/pr0tect/dev/rc1-operator-experience-33/docs/images/os/overview-37.png)](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/docs/images/os/overview-37.png)

*Actual Build 37 installed lab VM. [Threat intelligence](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/docs/images/os/intelligence-37.png) · [Mobile view](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/docs/images/os/mobile-intelligence-37.png). Offline catalog and local reference features are present; full scheduled appliance source syncing, GeoIP and IPS management are not complete.*

## Install in a lab

### Latest development installer — Build 37

**[Download pr0tect-os-37.iso](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765)** (768.75 MiB; 806,092,800 bytes) · [SHA256SUMS-37](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230) · [Build 37 verification and limitations](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/os/appliance/BUILD-37.md) · [Independent GitHub re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53089980150)

SHA-256: `9a2f3c8094fe7780b003a0910da1b09c10c4ab1b1d1ec8e71171398a0b0835b6`.

This is the newest verified **unsigned development ISO**, not RC1 or a stable release. GitHub sign-in is required; the Actions download expires April 1, 2027 UTC. BIOS and non-Secure-Boot UEFI optical install, disk readback and boot, private HTTPS login, real installed browser, dual-NIC DHCP and static IP persistence, NAT and IPv4 blacklist Observe/Block packet tests, and independent GitHub readback passed. Default VGA and full RC1 qualification remain open. No compatible signed .p0u is available; do not replace or upgrade an existing installation. Development source and evidence are on [the appliance development branch](https://github.com/agit8or1/pr0tect/tree/dev/rc1-operator-experience-33).

**Fresh lab install** — Download the ISO and checksum, verify the SHA-256, and attach it to a disposable x86-64 Proxmox VM with a new blank disk. Select SeaBIOS or OVMF without Secure Boot, put CD/DVD first, and use isolated test networking. After the installer confirms verified installation, detach the ISO and boot from the system disk. Keep existing systems and disks intact.

**Archived installers** — [Build 36 lab ISO](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18365023247) · [Public Build 25](https://agit8or1.github.io/pr0tect/) · [Build 29 maintainer draft](https://github.com/agit8or1/pr0tect/releases/tag/untagged-ed38d7367f8740d29849). The historical Build 25 public download and stable update channel are unchanged.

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
