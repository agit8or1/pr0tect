<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="420">
</picture>

### A self-hosted security gateway for MSPs and IT teams

When a vulnerability is announced, pr0tect will help you find exposed web and network services, check for earlier suspicious activity and test temporary protections while you prepare the vendor patch. After deployment, it will verify the fix and show which services still need attention.

**Early development · Monitor-only HTTPS lab · No production release**

[![Project status](https://img.shields.io/badge/status-development-2563EB)](CHANGELOG.md) [![Roadmap](https://img.shields.io/badge/roadmap-public-0D9488)](ROADMAP.md) [![Feedback](https://img.shields.io/badge/feedback-GitHub%20Issues-14243A)](https://github.com/agit8or1/pr0tect/issues)

[Overview](#why-pr0tect) · [Mockups](docs/MOCKUPS.md) · [Features](FEATURES.md) · [Architecture](docs/ARCHITECTURE.md) · [Comparison](COMPARISON.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

<a href="ROADMAP.md"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">
  <img src="docs/dev-status.svg" width="880" alt="Progress toward the first web pilot. The development status table below lists the figures by phase.">
</picture></a>

<sub>[Progress by phase](#development-status) · [How we measure progress](docs/DEVELOPMENT_STATUS.md) · [Full roadmap](ROADMAP.md)</sub>

</div>

## One-command demo

Paste this into a Linux or Ubuntu WSL terminal with Bash and curl. The [installer](install.sh) downloads the verified demo, prepares a private Python environment and starts the dashboard. On Debian or Ubuntu it may ask for sudo to install missing Python prerequisites.

```sh
curl -fsSL https://raw.githubusercontent.com/agit8or1/pr0tect/4e5e61147fef98f3c3166adc72066c774340fe10/install.sh | bash
```

Open [http://127.0.0.1:8787](http://127.0.0.1:8787). Choose **Run test → Mixed traffic**, then open **Request log** and select a request. The demo sends synthetic HTTPS traffic through a temporary local gateway. Rule matches stay in monitor mode.

Press **Ctrl+C** to stop. Restart offline with `~/.local/share/pr0tect-demo/start`.

[Installation and removal](docs/INSTALL.md) · [Dashboard guide and remote access](docs/GATEWAY.md#interactive-dashboard) · [Inspect the pinned script](https://github.com/agit8or1/pr0tect/blob/4e5e61147fef98f3c3166adc72066c774340fe10/install.sh)

## Try the HTTPS gateway

The [loopback lab](docs/GATEWAY.md) creates a temporary HTTPS origin and proxy. A local client sends three requests and checks the responses. A policy match is recorded while the request reaches the origin. Unknown hosts are refused. Both listeners close after the test.

After [installing the lab dependencies](docs/TLS_LAB.md), run the following command from the repository root.

```sh
python3 -m pr0tect gateway-demo
```

This prototype checks HTTP/1.1 request metadata on one local service. Keep it out of live traffic.

## Try the service inventory

Run the [offline inventory demo](docs/INVENTORY.md) from this checkout on Linux with Python 3.10 or later. It uses the standard library.

```sh
python3 -m pr0tect demo
```

Open `pr0tect-demo.html` and expand **portal** to see the private route and conflicting version evidence. The [inventory commands](docs/INVENTORY.md#keep-an-inventory) save service profiles, track revisions and generate a report for one tenant.

The [private certificate lab](docs/TLS_LAB.md) exercises issuance, live rotation and upstream TLS verification. The first phase has local automated evidence. Independent pilot review remains open.

## Interface mockups

These three design concepts use fictional customers and sample data. The figures illustrate the proposed workflow. The mockup figures do not represent test results.

[![Dashboard mockup showing service coverage, pending reviews, request activity and gateway health across customers](docs/images/mockups/dashboard-dark.png)](docs/images/mockups/dashboard-dark.png)

**Fleet dashboard** · See which services lack a policy and which rules need approval.

| [Service settings](docs/images/mockups/service-light.png) | [Rule review](docs/images/mockups/rule-review-dark.png) |
| --- | --- |
| [![Light theme IIS portal mockup with monitor mode, service details and protection settings](docs/images/mockups/service-light.png)](docs/images/mockups/service-light.png) | [![Dark theme rule review mockup with example validation results, approval scope and rollback controls](docs/images/mockups/rule-review-dark.png)](docs/images/mockups/rule-review-dark.png) |
| Check what the gateway would block in monitor mode. | Review test results and limit approval to one service. |

[View all three mockups at full size](docs/MOCKUPS.md)

## Why pr0tect

A vendor announces a critical IIS vulnerability on Friday afternoon. A customer needs the site online through the weekend. The update requires testing and a maintenance window. What can you safely block in the meantime?

The proposed [IIS pilot](docs/PILOT.md) follows that decision from the first alert through recovery. [Run the offline example](docs/PILOT.md#run-the-offline-example) to compare policies on 1,000 fictional requests.

| Question | What the operator should see |
| --- | --- |
| Does the advisory apply here? | The affected product and version, the matching service and any missing inventory data. |
| Was there earlier activity? | The earliest matching event, the history available for review and any gaps. A match gives the investigator a lead. |
| Would this rule interrupt legitimate work? | A comparison of the current and proposed policies, including requests the simulator could not evaluate. |
| Are all routes covered? | The verified paths, the active rule revision and any routes where inspection is partial or unknown. |
| What if we need to restrict access now? | A preapproved emergency profile with a preview, expiry time and local recovery control. |
| Can we retire the temporary rule? | Fresh patch evidence for each instance, service checks and a separate list of open investigations. |

This approach is called **virtual patching**. It can reduce exposure when a gateway can recognize a harmful request. The vulnerable software still needs its vendor fix.

## From advisory to verified remediation

The planned gateway will keep threat research separate from live traffic. Each step will leave evidence an administrator can review.

1. **Find exposed services.** Check multiple feeds hourly against dated inventory and configuration records. Flag unknown versions.
2. **Review earlier activity.** Compare retained event metadata with the advisory and preserve relevant evidence in a scoped case.
3. **Simulate a change.** Import or draft a narrow rule. Test it against expected matches and legitimate workflows, including sign-in, uploads and API calls.
4. **Observe before blocking.** Review the results in monitor mode. Approve the exact revision for one service and time window.
5. **Verify protection continuously.** Check routing, inspection and service health. Disable a bad rule or restore the last authorized behavior locally.
6. **Verify the vendor fix.** Recheck each instance, review remaining exposure and record the decision to retire the temporary rule.

**Optional AI.** Multiple models can assist with [research, drafting, review and incident analysis](FEATURES.md#optional-ai-roles). The pilot will support local models and a fully manual workflow. Hosted providers are a later opt-in. Approved rules keep working within their validity window during a feed, controller or model outage.

## Beyond the web

The first pilot focuses on a reverse proxy for HTTP and HTTPS. Later modules will add controls appropriate to each protocol. The [feature plan](FEATURES.md) explains the limits of each one.

| Service | Planned protection | Scope |
| --- | --- | --- |
| IIS, Apache, Nginx and APIs | Inspect requests, apply service rules and measure false positives | First pilot |
| Remote access | Restrict sources and correlate authentication events for SSH, RDP and RD Gateway | Later |
| Mail, DNS and SIP | Validate supported protocol exchanges where the gateway has visibility | Later |
| Other TCP and UDP services | Apply network policies and connection limits | Later |

Encrypted sessions that pass through unchanged will have limited visibility. A forwarded port alone cannot provide application inspection. Volumetric DDoS mitigation is outside the project scope.

## For MSPs

A technician should be able to start with one advisory, find the customers who might be affected and see which services still need attention. A rule approved for one customer must stay within that customer's scope.

| Planned integration | Purpose |
| --- | --- |
| [Clientst0r](https://github.com/agit8or1/clientst0r) | Match customer inventory, update exposure records and keep related alerts in one ticket. |
| [Rem0te](https://github.com/agit8or1/rem0te) | Coordinate authorized patch deployment and verify versions and restart state before retiring a temporary rule. |
| [OPNManager](https://github.com/agit8or1/OPNMGR) | Request time-limited firewall actions with approval, expiration and reversal. |
| [m0nitor](https://github.com/agit8or1/m0nitor) | Correlate gateway decisions with observed network changes. |
| [Agit8or Connect](https://github.com/agit8or1/agit8or-connect) | Pair installations with explicit permissions for each customer and action. |

The first pilot will test these exchanges with [local simulations](docs/PILOT.md#integration-checks-without-live-access). Live connections follow in [F4](ROADMAP.md#f4). The gateway must work independently.

## Development status

The first milestone is a lab pilot for a single web service. Development, testing, pilot approval and production use each require evidence. Later protocols and fleet management are tracked separately.

<!-- generated:progress:start -->

| Pilot phase | Dev | Test | Pilot ready | Production use |
| --- | ---: | ---: | ---: | ---: |
| [P1](ROADMAP.md#p1) · Service inventory and access (9) | 100% | 50% | 0% | 0% |
| [P2](ROADMAP.md#p2) · Web gateway and service policies (10) | 70% | 40% | 0% | 0% |
| [P3](ROADMAP.md#p3) · Threat intelligence and exposure history (8) | 0% | 0% | 0% | 0% |
| [P4](ROADMAP.md#p4) · Rule authoring and validation (11) | 0% | 0% | 0% | 0% |
| [P5](ROADMAP.md#p5) · Enforcement and recovery (10) | 0% | 0% | 0% | 0% |
| [P6](ROADMAP.md#p6) · Pilot operations and release review (12) | 2% | 4% | 0% | 0% |
| **Overall (60 items)** | **27%** | **15%** | **0%** | **0%** |

Updated 2026-12-13 · 33 later items excluded · [Method](docs/DEVELOPMENT_STATUS.md) · [Machine-readable status](docs/dev-status.json)

<!-- generated:progress:end -->

## Documentation

Start with the roadmap for delivery order or the feature plan for coverage by service.

| Guide | What it covers |
| --- | --- |
| [Local inventory](docs/INVENTORY.md) | Run the demo, import a service profile and review its history |
| [Roadmap](ROADMAP.md) | Milestones, dependencies and acceptance criteria for each item |
| [First web pilot](docs/PILOT.md) | An example exposure report, lab scenarios, performance targets and recovery exercises |
| [Feature plan](FEATURES.md) | Protection modes, service profiles and inspection limits |
| [Architecture](docs/ARCHITECTURE.md) | Traffic handling, rule validation, trust boundaries and recovery |
| [Comparison](COMPARISON.md) | How the proposed workflow compares with Cloudflare and CrowdSec |
| [Progress methodology](docs/DEVELOPMENT_STATUS.md) | Scoring, evidence and regeneration |
| [Security](SECURITY.md) | Private reporting, data handling and support status |
| [Changelog](CHANGELOG.md) | Published changes and release status |

## Community

Which service would you protect first? [Open an issue](https://github.com/agit8or1/pr0tect/issues/new) with the protocol, the legitimate traffic you need to preserve and the failure you want to prevent. Use fictional examples. See [contributing](CONTRIBUTING.md) for documentation changes and [security reporting](SECURITY.md) for sensitive findings.

## More from MSP Reboot

Explore [Depl0y](https://github.com/agit8or1/Depl0y) for Proxmox infrastructure, [St0r](https://github.com/agit8or1/St0r) for UrBackup management and [Office Unbound](https://github.com/agit8or1/office-unbound) for a self-hosted workplace.

<div align="center">

[MSP Reboot](https://mspreboot.com) · [All projects](https://github.com/agit8or1?tab=repositories)

</div>
