<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="310">
</picture>

**A self-hosted gateway for teams managing multiple customers and private origins.**

[Install or upgrade](docs/TEST_INSTALL.md) · [Screenshots](docs/BETA32.md) · [Operator guide](docs/OPERATIONS.md) · [Release notes](CHANGELOG.md)

</div>

## [pr0tect OS · Build 17](os/README.md)

[Get the installer ISO or UI upgrade](os/downloads/README.md) · [Import pfSense or OPNsense](os/appliance/README.md#inspect-an-existing-firewall-before-installation) · [Test results](os/appliance/EVIDENCE.md) · [Roadmap](os/ROADMAP.md)

The installable firewall and router lives under **os/appliance/**. Use an isolated x86-64 UEFI lab. Physical hardware qualification is pending.

## pr0tect Gateway


> **[v0.1.0-beta.32](BETA.md) · Private testing only.** Back up the VM before upgrading. Choose **Updates → Check GitHub** on a supported beta installation. The release channel is `main`. Production approval is pending.

[![Managed gateway dashboard with policy coverage, HTTPS traffic, service health and alerts](docs/gateway-evidence/beta32/gateway-1600x900.png)](docs/gateway-evidence/beta32/gateway-1920x1080.png)

*Actual managed gateway in a private lab. Traffic comes from isolated tests. Vulnerability counts come from a synchronized advisory snapshot.* [Light theme](docs/gateway-evidence/beta32/gateway-light.png)

## What does it check?

pr0tect routes HTTPS by hostname, checks the request against the selected service policy and forwards permitted traffic to a verified origin. The dashboard separates four questions.

| Question | Where to look |
| --- | --- |
| Which rules can apply? | **HTTP scan rules** totals OWASP rules within policy plus assigned custom rules and virtual patches. Open it for blocking and monitoring assignments. |
| Which CVEs have checks? | **Coverage → Traffic coverage** lists CVEs named in the rule library and identifies which have checks on running routes. |
| Which known exploits lack a named check? | Open **Coverage → Known exploits**, choose **Network · no explicit reference** and select **Search catalog**. |
| What actually happened? | **Traffic** shows observed matches, decisions and inspection gaps. A rule match alone does not establish that a request was blocked. |

A CVE record is an advisory. A signature can match many variants. Neither total measures the number of attacks prevented. [See the measured breakdown](docs/BETA32.md).

## Connect a service

1. [Prepare a private Ubuntu VM](docs/TEST_INSTALL.md) and keep the management interface private.
2. [Configure DNS and firewall forwarding](docs/OPERATIONS.md#configure-the-firewall). Check the customer, listener, hostname and private backend in **Routing**.
3. Use **Services → Add service** to select TLS settings and a policy. [Verify the route](docs/OPERATIONS.md#prove-traffic-is-protected) with benign requests and independent origin receipts before enabling blocking.

| [Route map](docs/gateway-evidence/beta22/routing.png) | [Service wizard](docs/gateway-evidence/beta22/service-guide.png) |
| --- | --- |
| [![Managed routing map](docs/gateway-evidence/beta22/routing.png)](docs/gateway-evidence/beta22/routing.png) | [![Add service review step](docs/gateway-evidence/beta22/service-guide.png)](docs/gateway-evidence/beta22/service-guide.png) |

Encrypted passthrough preserves the application’s TLS session and provides no HTTP payload inspection. Keep RD Gateway private. Review [tenant routing limits](docs/TENANT_GATEWAY.md) and [inspection capabilities](docs/PROTECTION.md) before testing.

## Guides

| Task | Documentation |
| --- | --- |
| Operate the gateway | [Navigation](docs/BETA20.md) · [Certificates and services](docs/LIVE_SERVICES.md) · [Backup and recovery](docs/OPERATIONS.md#back-up-and-restore) |
| Manage detection | [Rule coverage](docs/BETA21.md) · [Threat feeds and testing](docs/BETA19.md) · [File scanning](docs/BETA17.md) · [Honeypot](docs/HONEYPOT.md) |
| Evaluate readiness | [Feature plan](FEATURES.md) · [Architecture](docs/ARCHITECTURE.md) · [Acceptance evidence](docs/GATEWAY_ACCEPTANCE.md) · [Capacity](docs/CAPACITY.md) |
| Contribute | [Engineering standards](docs/ENGINEERING.md) · [Contributing](CONTRIBUTING.md) · [Private security reporting](SECURITY.md) |

## Development status

[Roadmap](ROADMAP.md) · [Scoring method](docs/DEVELOPMENT_STATUS.md) · [Pilot requirements](docs/PILOT.md)

<details>
<summary>View tracked development, testing and approval milestones</summary>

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
