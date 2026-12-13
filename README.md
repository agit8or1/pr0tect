<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="420">
</picture>

### A self-hosted security gateway for web and network services

pr0tect will help MSPs and IT teams block attempts to exploit vulnerable services while they test and deploy vendor patches. Multiple AI models will turn threat reports into candidate rules for independent testing and local approval.

**Design phase · Web applications and APIs first · No installable release yet**

[![Project status](https://img.shields.io/badge/status-design-2563EB)](CHANGELOG.md) [![Roadmap](https://img.shields.io/badge/roadmap-public-0D9488)](ROADMAP.md) [![Feedback](https://img.shields.io/badge/feedback-GitHub%20Issues-14243A)](https://github.com/agit8or1/pr0tect/issues)

[Overview](#why-pr0tect) · [Mockups](docs/MOCKUPS.md) · [Features](FEATURES.md) · [Architecture](docs/ARCHITECTURE.md) · [Comparison](COMPARISON.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

<a href="ROADMAP.md"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">
  <img src="docs/dev-status.svg" width="880" alt="Progress toward the first web pilot. The development status table below lists the figures by phase.">
</picture></a>

<sub>[Progress by phase](#development-status) · [How we measure progress](docs/DEVELOPMENT_STATUS.md) · [Full roadmap](ROADMAP.md)</sub>

</div>

## Interface mockups

These three design concepts use fictional customers and sample data. The figures illustrate the proposed workflow. No gateway tests have run.

[![Dashboard mockup showing service coverage, pending reviews, request activity and gateway health across customers](docs/images/mockups/dashboard-dark.png)](docs/images/mockups/dashboard-dark.png)

**Fleet dashboard** · See which services lack a policy and which rules need approval.

| [Service settings](docs/images/mockups/service-light.png) | [Rule review](docs/images/mockups/rule-review-dark.png) |
| --- | --- |
| [![Light theme IIS portal mockup with monitor mode, service details and protection settings](docs/images/mockups/service-light.png)](docs/images/mockups/service-light.png) | [![Dark theme rule review mockup with example validation results, approval scope and rollback controls](docs/images/mockups/rule-review-dark.png)](docs/images/mockups/rule-review-dark.png) |
| Check what the gateway would block in monitor mode. | Review test results and limit approval to one service. |

[View all three mockups at full size](docs/MOCKUPS.md)

## Why pr0tect

A vendor announces a critical IIS vulnerability on Friday afternoon. A customer needs the site online through the weekend. The update requires testing and a maintenance window. What can you safely block in the meantime?

With pr0tect, the goal is to answer three questions for each exposed service.

| Question | What the operator should see |
| --- | --- |
| Does the advisory apply here? | The affected product and version, the matching service and any missing inventory data. |
| Would this rule interrupt legitimate work? | Test results and a count of requests that would have matched in monitor mode. |
| How do I undo a bad decision? | The exact rule revision, who enabled it and a one-click return to the previous policy. |

This approach is called **virtual patching**. It can reduce exposure when a gateway can recognize a harmful request. The vulnerable software still needs its vendor fix.

## From advisory to enforcement

The planned gateway will keep threat research separate from live traffic. Each step will leave evidence an administrator can review.

1. **Match the advisory.** Check multiple feeds hourly and correlate product names, versions and exposure. Flag uncertain matches for review.
2. **Propose a narrow rule.** Import a maintained signature or have one AI model draft a rule and another review it. Record the sources, assumptions and limits.
3. **Test it offline.** Reject invalid or expensive rules. Check expected matches and legitimate requests, including logins, uploads and API calls.
4. **Observe before blocking.** Show what would change for one service. Require approval before the pilot blocks anything.
5. **Watch the result.** Compare errors, latency and traffic volume with the previous policy. Disable one rule or restore the last working bundle if service health declines.

**Optional AI.** Administrators should be able to choose local models, opt into a hosted provider or leave AI disabled. A running gateway must keep enforcing approved rules when models, feeds or the management server are unavailable.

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
| [Rem0te](https://github.com/agit8or1/rem0te) | Check software versions and patch status before retiring a temporary rule. |
| [OPNManager](https://github.com/agit8or1/OPNMGR) | Request time-limited firewall actions with approval, expiration and reversal. |
| [m0nitor](https://github.com/agit8or1/m0nitor) | Correlate gateway decisions with observed network changes. |
| [Agit8or Connect](https://github.com/agit8or1/agit8or-connect) | Pair installations with explicit permissions for each customer and action. |

All integrations are future work. The first pilot must work independently.

## Development status

The first milestone is a lab pilot for a single web service. A feature earns credit only when there is evidence for it. Later protocols and fleet management are tracked separately.

<!-- generated:progress:start -->

| Pilot phase | Dev | Test | Ready |
| --- | ---: | ---: | ---: |
| [P1](ROADMAP.md#p1) · Service inventory and access (6) | 0% | 0% | 0% |
| [P2](ROADMAP.md#p2) · Web gateway and service policies (8) | 0% | 0% | 0% |
| [P3](ROADMAP.md#p3) · Threat intelligence and matching (6) | 0% | 0% | 0% |
| [P4](ROADMAP.md#p4) · Rule authoring and validation (8) | 0% | 0% | 0% |
| [P5](ROADMAP.md#p5) · Enforcement and recovery (8) | 0% | 0% | 0% |
| [P6](ROADMAP.md#p6) · Pilot operations and release review (8) | 0% | 0% | 0% |
| **Overall (44 items)** | **0%** | **0%** | **0%** |

Updated 2026-12-13 · 29 later items excluded · [Method](docs/DEVELOPMENT_STATUS.md) · [Machine-readable status](docs/dev-status.json)

<!-- generated:progress:end -->

## Documentation

Start with the roadmap for delivery order or the feature plan for coverage by service.

| Guide | What it covers |
| --- | --- |
| [Roadmap](ROADMAP.md) | Milestones, dependencies and acceptance criteria for each item |
| [Feature plan](FEATURES.md) | Protection modes, service profiles and inspection limits |
| [Architecture](docs/ARCHITECTURE.md) | Traffic handling, rule validation, trust boundaries and recovery |
| [Comparison](COMPARISON.md) | Where the design overlaps with Cloudflare WAF and Spectrum |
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
