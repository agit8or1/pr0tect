**[v0.1.0-beta.21 on main](BETA.md)** · [Service rule coverage](docs/BETA21.md) · [New menu and AI drafts](docs/BETA20.md) · [Coverage and rule lab](docs/BETA19.md) · [What gets checked?](docs/BETA18.md) · [Upload protection](docs/BETA17.md) · [Managed CVE checks](docs/BETA16.md) · [Update signatures](docs/UPDATE_CHANNELS.md#signature-updates) · [Guided setup](docs/BETA14.md) · [Install or upgrade](docs/TEST_INSTALL.md) · [Customer administration and routing](docs/TENANT_GATEWAY.md) · [Release policy](docs/UPDATE_CHANNELS.md)

Every release, including each beta, is published on `main`. Beta.9 through beta.20 users can check for beta.21 under **Updates → Check GitHub** (called **Software updates** on older builds). Back up the complete test VM first.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/github/pr0tect-wordmark-dark.svg">
  <img src="docs/images/github/pr0tect-wordmark.svg" alt="pr0tect" width="420">
</picture>

### A self-hosted security gateway for MSPs and IT teams

pr0tect runs as a standalone Ubuntu service. The browser wizard connects HTTPS applications and immediate TLS services to verified private origins. HTTPS requests pass through ModSecurity and the OWASP Core Rule Set. Private TCP pass-through and bounded UDP DNS are also available. Set client access rules, test the origin and inspect live forwarding, rejection and error counts.

**[Install or upgrade](docs/TEST_INSTALL.md) · [Firewall setup](docs/OPERATIONS.md#configure-the-firewall) · [Full operator guide](docs/OPERATIONS.md)**

Development branch · Live listeners are opt-in · Public production approval pending

[![Project status](https://img.shields.io/badge/status-development-2563EB)](CHANGELOG.md) [![Roadmap](https://img.shields.io/badge/roadmap-public-0D9488)](ROADMAP.md) [![Feedback](https://img.shields.io/badge/feedback-GitHub%20Issues-14243A)](https://github.com/agit8or1/pr0tect/issues)

[Overview](#why-pr0tect) · [Mockups](docs/MOCKUPS.md) · [Features](FEATURES.md) · [Architecture](docs/ARCHITECTURE.md) · [Comparison](COMPARISON.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

<a href="ROADMAP.md"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg?v=68946f20294d">
  <img src="docs/dev-status.svg?v=68946f20294d" width="1000" alt="Project progress for the web pilot and all additional product tracks. The development status table below provides the same scores.">
</picture></a>

<sub>[Progress by track](#development-status) · [How we measure progress](docs/DEVELOPMENT_STATUS.md) · [Full roadmap](ROADMAP.md)</sub>

</div>

## Managed gateway

[WAF coverage, supported protocols, live metrics and automatic certificate renewal](docs/PROTECTION.md)

[Managed service presets, temporary restrictions and encrypted migration](docs/MANAGED_ROADMAP.md)

[Install or upgrade the systemd gateway](docs/TEST_INSTALL.md), then [add a real HTTPS or TLS origin](docs/LIVE_SERVICES.md). The authenticated wizard checks the upstream certificate and connectivity before activation. Client allowlists, deny lists and rate limits apply to live listeners. HTTPS also enforces methods, request framing and size limits. The remaining Atlas exercises use simulated traffic. Production approval remains open.

## Separate development lab

A [rollback during traffic](docs/CAPACITY.md#rollback-during-traffic) restored a permitted request while 199 background TLS connections stayed open. [Matched request timings](docs/CAPACITY.md#timing-the-slowest-requests) separate client delay, inspection and origin time. Dedicated capacity testing remains open.

**Production release on hold.** The [December 21 testing checkpoint](docs/TEST_READINESS.md) tracks missing functions and includes a repeatable isolated rehearsal. Use [service dependencies](docs/SERVICE_WIZARD.md#service-dependencies) to review upstream issues alongside each service’s own result.

In the separate synthetic lab try **+ Add service** in the [service wizard](docs/SERVICE_WIZARD.md). Test the origin certificate, routing, audit trail and six application workflows before starting a separate local monitor. Schedule checks during review and open [Needs attention](docs/SERVICE_WIZARD.md#review-service-health) to investigate failures and upcoming certificate renewals. [Plan maintenance](docs/SERVICE_WIZARD.md#planned-maintenance) to pause checks for a single service during scheduled work. Use `add-service` to save a tested configuration in an enrolled workspace.

The [inventory](docs/INVENTORY.md#linux-acceptance) and [two-worker gateway](docs/GATEWAY.md#two-worker-acceptance) exercises verified workspace isolation, certificate renewal, routing, inspection limits and baseline reviews. The monitor-only gateway passed [six web workflows per server](docs/GATEWAY.md#workflow-compatibility) on IIS 10.0, Apache 2.4.58 and Nginx 1.24.0. The [certificate inventory](docs/TLS_LAB.md#certificate-inventory) also tracks public X.509 certificates for other services.

In the [HTTPS renewal and rollback exercise](docs/TLS_LAB.md#external-renewal-and-rollback), two Linux workers switched to a renewed certificate and back while four existing sessions stayed usable. A replacement worker could still use the verified identity during an incomplete update. The external issuer remains responsible for renewal.

[Phase 3](docs/ADVISORIES.md) links advisory revisions with earlier requests, build evidence and gaps. A [three-server review](docs/ADVISORIES.md#web-server-evidence) preserved the original findings across a backport and a withdrawal. The [final three-server checks](docs/ADVISORIES.md#phase-3-acceptance) verified refresh recovery, revision conflicts and listener coverage.

[Signed offline updates](docs/OFFLINE.md) let an administrator review a local advisory file, rotate signing keys and withdraw a snapshot at multiple sites. Each gateway suspends dependent trials when it processes a recall or the signed evidence expires. Disconnected sites need a local copy of the notice. Connected sites can [check for signed recalls](docs/OFFLINE.md#optional-https-recall-checks) every five minutes. [Community review](docs/HONEYPOT.md#independent-review-of-counts) requires two independent groups and a local match.

The [gateway pair](docs/AVAILABILITY.md) checks failover between two isolated monitors. [Delegated reviews](docs/CUSTOMERS.md#delegated-site-reviews) separate technician and service account permissions by site.

The [TCP and UDP lab](docs/TRANSPORT.md) limits peers and expires idle sessions. [Agit8or Connect intake](docs/CONNECT.md) verifies signed alert files and tracks recovery locally. The [container exercise](docs/CONTAINER.md) supports disposable and [persistent HTTPS monitors](docs/CONTAINER.md#persistent-monitor) without external networking.

[Phase 4 and Phase 5](docs/TRIAL.md) now cover signed rule review, an isolated HTTPS trial, emergency restrictions, rollback and patch follow-up. Monitoring remains the default.

[Custom rules](docs/CUSTOM_RULES.md) let an operator flag specific requests or validate JSON fields for an API endpoint. Preview the impact on synthetic requests before saving. An administrator can then pause requests that fail a particular check while valid requests continue to reach the same endpoint.

[Emergency traffic controls](docs/TRAFFIC.md) let a local administrator stop inbound forwarding for one HTTPS service or pause only requests matching an alert. Choose a source, an HTTP method and route, or a matching built-in or custom rule. Timed pauses expire automatically. Opening a review link leaves traffic unchanged.

[Phase 6 operations](docs/PILOT_OPERATIONS.md) cover incident evidence, isolated restore, private package reversal and separate honeypot opt-ins. The [200-connection test](docs/CAPACITY.md) verified 93,600 responses across HTTP/1.1 and HTTP/2. Every short run sustained at least 250 requests per second. Five of six comparisons exceeded a latency limit. Dedicated testing and [independent review](docs/RELEASE_REVIEW.md) remain open. No public beta has been approved.

The [VM sizing wizard](docs/SIZING.md) estimates CPU, RAM, bandwidth and external log storage from active users or measured traffic. Compare small VMs with 40+ vCPU examples, substitute a local benchmark and save a test plan. The [compact workload](docs/SIZING.md#compact-workload-evidence) verified 12,480 responses. The [Linux worker pool](docs/WORKERS.md) now distributes TLS connections across processes with shared rate limits and audit history. [Tests with 1–40 workers](docs/WORKERS.md#shared-host-measurements) verified 79,200 responses and matching audit commits on six gateway CPUs. In a [separate recovery test](docs/WORKERS.md#recovery-exercise), 390 of 400 open TLS connections stayed usable after a worker stopped. Performance on a dedicated 40+ vCPU host remains unverified.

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

The proposed [IIS pilot](docs/PILOT.md) follows that decision from the first alert through recovery. The [policy comparison](docs/PILOT.md#policy-comparison) covers 1,000 fictional requests.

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

**Optional AI.** The planned model integrations can assist with [research, drafting, review and incident analysis](FEATURES.md#optional-ai-roles). The lab supports a manual workflow and small local classifiers for synthetic cases. [Optional HTTPS reviews](docs/AI_REVIEW.md) require explicit selection, per-workspace budgets and per-call approval. Approved rules keep working within their validity window during a feed, controller or model outage.

## Beyond the web

The first pilot focuses on a reverse proxy for HTTP and HTTPS. Later modules will add controls appropriate to each protocol. The [feature plan](FEATURES.md) explains the limits of each one.

| Service | Planned protection | Scope |
| --- | --- | --- |
| IIS, Apache, Nginx and APIs | Inspect requests, apply service rules and measure false positives | First pilot |
| Nextcloud | [Browser sign-in, WebDAV, link sharing and sync](docs/APPLICATION_LABS.md#nextcloud-results) | Isolated 31.0.14 lab |
| Signed authentication | Check MFA and temporary per-account restrictions on a TCP relay | [Local identity lab](docs/IDENTITY_GATE.md) |
| SSH | Match trusted server outcomes to admitted sessions | [OpenSSH lab](docs/SSH.md) |
| RDP | [Native display and source checks](docs/APPLICATION_LABS.md#rdp). Authentication outcomes remain unknown | Isolated TCP lab |
| RD Gateway | [Separate HTTPS and UDP transport checks](docs/TRANSPORT.md#rd-gateway-transport-rehearsal) | Native paths unverified |
| DNS | Check exact name and record type permissions and TCP retry | [Loopback lab](docs/DNS.md) |
| SMTP, IMAP and POP3 | Test STARTTLS, queue health and encrypted mailbox sync | [Local mail lab](docs/MAIL.md) |
| SIP | [Two local clients registered and completed calls](docs/TRANSPORT.md#sip-signaling). UDP metadata only | Lab |
| LDAP, SNMP and MQTT | Check peer admission with fixed protocol exchanges | [Visibility matrix](docs/TRANSPORT.md#infrastructure-visibility-matrix) |
| VPN | [Outer connection controls](docs/TRANSPORT.md#vpn-transport-scope) | Isolated compatibility checks only |
| Other TCP and UDP services | Apply peer and session limits | [Loopback lab](docs/TRANSPORT.md) |

Encrypted sessions that pass through unchanged will have limited visibility. A forwarded port alone cannot provide application inspection. Volumetric DDoS mitigation is outside the project scope.

## For MSPs

[Client reports and policy templates](docs/CUSTOMERS.md) now work in an individual customer workspace. See public services, direct paths, temporary controls, certificate renewal counts and outstanding update findings in a printable HTML or JSON report. Preview inherited settings and overrides by service before a proposed rollout. The preview leaves every active policy unchanged.

A technician should be able to start with one advisory, find the customers who might be affected and see which services still need attention. A rule approved for one customer must stay within that customer's scope.

**Standalone operation.** No other MSP application, linked account or companion checkout is required for the gateway or standard tests. The [dashboard isolation test](scripts/test_standalone.py) blocks companion imports and permits loopback connections only. Integration labs are optional and run separately.

| Optional integration | Purpose |
| --- | --- |
| [Clientst0r](https://github.com/agit8or1/clientst0r) | [Verify one incident per condition in memory](docs/CONNECT.md#native-psa-lab). Live ticket creation remains open. |
| [Rem0te](https://github.com/agit8or1/rem0te) | [Check signed patch and restart evidence offline](docs/REM0TE.md#native-state-verification). No patch deployment. |
| [OPNManager](https://github.com/agit8or1/OPNMGR) | [Simulate firewall decisions offline](docs/FIREWALL_PREVIEW.md). Appliance validation remains open. |
| [m0nitor](https://github.com/agit8or1/m0nitor) | [Compare service transitions with offline probe results](docs/NETWORK_REPORT.md). |
| [Agit8or Connect](https://github.com/agit8or1/agit8or-connect) | Pair installations with explicit permissions for each customer and action. |

The first pilot will test these exchanges with [local simulations](docs/PILOT.md#integration-checks-without-live-access). Live connections follow in [F4](ROADMAP.md#f4). The gateway must work independently.

## Development status

The first milestone is a lab pilot for a single web service. Development, testing, pilot approval and production use each require evidence. The full project score includes the pilot, additional protocols, fleet management, deployment, sharing, application profiles and certificates.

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

## Documentation

Start with the roadmap for delivery order or the feature plan for coverage by service.

| Guide | What it covers |
| --- | --- |
| [Passive honeypot](docs/HONEYPOT.md) | Evidence scope, integrity checks, retention and optional reporting |
| [Local inventory](docs/INVENTORY.md) | Service profiles, evidence checks and revision history |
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
