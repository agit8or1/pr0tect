# pr0tect feature plan

[Managed gateway screenshots](docs/BETA28.md) · [Released beta](BETA.md) · [WAF acceptance evidence](docs/GATEWAY_ACCEPTANCE.md)

This plan includes future work. Check the linked acceptance evidence for verified behavior and remaining restrictions.

The [Add service wizard](docs/SERVICE_WIZARD.md) tests HTTPS connectivity and monitor behavior before a service is saved. Browser and terminal workflows are available for isolated labs. Optional [automatic checks](docs/SERVICE_WIZARD.md#automatic-health-checks) compare direct and proxied responses and report outages and recovery locally. [Health reports](docs/SERVICE_WIZARD.md#review-service-health) include recent pass counts, observed recovery intervals and certificate renewal warnings. [Planned maintenance](docs/SERVICE_WIZARD.md#planned-maintenance) pauses checks for a single service with automatic resumption and an audit history.

[Overview](README.md) · [Roadmap](ROADMAP.md) · [Architecture](docs/ARCHITECTURE.md)

**The [local inventory](docs/INVENTORY.md) and [HTTPS lab](docs/GATEWAY.md) support one local service with monitoring by default. The lab also supports separately approved traffic pauses and isolated enforcement trials.** The first pilot will ask whether an operator can protect a web service temporarily, measure the impact and remove the protection safely after patching.

## VM sizing

The [sizing wizard](docs/SIZING.md) compares a workload to the CPU and memory available to the gateway. It accepts active users or measured traffic and a growth allowance. A local benchmark can replace the reference estimates. The result includes a test workload, bandwidth, external audit storage, process limits and a printable plan. Resource estimates never enable additional listeners or change policy.

## A service profile

A profile brings the service owner, software inventory, exposure and policies together. The operator should be able to answer the following questions without searching several systems.

| Decision | Information needed |
| --- | --- |
| Who needs access? | Approved sources, countries, identities where available and time-limited exceptions |
| What can the gateway inspect? | Listener, protocol, encryption boundary, trusted proxies and any uninspected paths |
| Is the software affected? | Product, components, build, evidence date, advisory revision and uncertainty for each instance |
| What is actually active? | Applied policy revision, mode, last successful check, expiration and recent health |
| Who can make a change? | Scoped roles, approval history and recovery access |

An unknown version must stay visible. A rule can cover only part of an advisory, and a service may still be reachable by another route. Preserve those gaps in the report even when a rule is active.

**Service fingerprinting** uses authorized inventory exports and configuration snapshots. Each observation carries its source and collection time. If sources disagree, show both values and request review. Track certificate ownership, renewal, expiry and upstream validation alongside the service.

**Application behavior learning** uses approved periods of normal traffic. Show typical methods, route templates, request sizes and frequency per service. Flag changes and low sample counts. Keep the previous baseline until the owner accepts the new one. A deviation can prompt investigation but cannot automatically become a block or an exception.

## Certificate management

The [certificate registry](docs/TLS_LAB.md#certificate-inventory) tracks server, client, issuer and signing certificates across protocols. The HTTPS lab supports automatic private renewal and validated replacement of operator-managed certificates. Mail, directory services, VPNs, RDP and database certificates can be inventoried now. Their service-specific deployment and inspection checks remain separate work.

## Passive honeypot

The [isolated HTTPS decoy](docs/HONEYPOT.md) records a minimal timeline for an operator to investigate. Evidence can stay entirely local. Private reporting and shared pr0tect reporting each require their own one-time approval for a counts-only report. No automatic reporting, active response or traffic forwarding is enabled.

## Historical exposure analysis

The [advisory reviewer](docs/ADVISORIES.md) checks earlier request metadata against the inventory revision active at the time. It shows requested and retained windows, evidence gaps and first and last observations. Operators can preserve the original review across vendor updates and withdrawals. An offline HTML report separates affected builds from enforcement evidence, investigations and verified fixes.

**Incident response mode** gives a technician a case with an owner, a UTC timeline, evidence references and separate tasks for investigation, temporary protection and patching. An earlier match warrants review. Only an authorized investigator can mark a compromise confirmed. A successful patch does not close that investigation.

See the [illustrative exposure report](docs/PILOT.md#an-advisory-arrives-on-friday) for a service with an incomplete history.

## Protection modes

New services start in monitor mode. The pilot plan covers the following behaviors.

| Mode | Expected behavior |
| --- | --- |
| Monitor | Count potential blocks and show the matching rule. Forward otherwise valid requests. |
| Enforce | Apply only approved rules for the selected service. Keep proposed changes in monitor mode. |
| [Emergency traffic pause](docs/TRAFFIC.md) | The local HTTPS lab can stop one service or pause matching requests for 5, 15, 30 or 60 minutes. A confirmed trigger can pause one scope after repeated detections. |
| Emergency lockdown | Activate a preapproved restriction for verified source addresses, VPN networks or administrators at a supported identity boundary. Preview access and recovery before activation. |

An authorized operator can activate a prepared lockdown profile in one action after review. A reason, owner, deadline and tested local recovery path are required. Cancel locally or let the restriction expire automatically. A restart must preserve the deadline. Disabling a rule or ending an exception must preserve unrelated protections.

## Custom rules and API requests

The [custom rule editor](docs/CUSTOM_RULES.md) supports up to 64 rules per service. Match a method and route, content type or size threshold, or flag JSON objects with missing, extra or incorrectly typed fields. The editor previews synthetic examples and shows how existing cases change before committing a revision. The offline request trace checks a local sample against one selected revision. A separate administrator action can pause a matching signature or arm a timed trigger.

## Policy simulation and coverage

The [template preview](docs/CUSTOMERS.md#policy-template-preview) shows which settings come from the template, customer or service. Up to 64 services can be grouped for review within one customer workspace. Plans cannot deploy changes. The [client report](docs/CUSTOMERS.md#client-report) exports a separate summary of exposure, gaps, controls, updates and certificate renewal needs.

The first [offline method reviewer](docs/GATEWAY.md#method-replay) compares one proposed route change on synthetic examples and retained metadata. Show newly denied, newly allowed, unchanged and unevaluable requests. Break changes down by route and critical workflow. Include sample size, observation dates and exclusions. Historical simulation supplements live monitor mode, especially when past events lack fields needed for replay.

Check routing, the active revision and inspection health after changes and at regular intervals. Report coverage for a specific advisory, service and declared set of paths.

| Coverage | Meaning |
| --- | --- |
| Complete within the tested scope | All declared relevant paths have fresh checks and enforce the tested mitigation. List the scope, test limits and verification time. |
| Partial | At least one path is covered and another path or required inspection step remains uncovered or uncertain. |
| Unverified | Evidence is missing, stale or inconclusive, or a candidate is still in monitor mode. |
| Unavailable | No reliable gateway mitigation can be applied to the affected traffic. Escalate patching and consider temporary access restrictions. |

Keep the software version, rule mode, mitigation coverage, investigation status and vendor patch status separate. A route check proves only that the tested path applied the expected policy. Report unsupported traffic and any suspected bypass separately.

## Protocol coverage

Connection controls can restrict who connects and how often. Application controls require a compatible parser and visibility into the exchange. The gateway should state the level it actually delivers for each listener.

| Target | Intended control | Limit to disclose |
| --- | --- | --- |
| [HTTP and HTTPS](ROADMAP.md#p2) | Web application firewall rules, route limits and API policies | HTTPS inspection requires TLS termination. Large or unsupported bodies may be only partially inspected. |
| [RD Gateway](ROADMAP.md#f1) | Source policy and session health with trusted gateway events | HTTPS transport does not guarantee visibility into the desktop session or UDP path. |
| [SSH](docs/SSH.md) | Check source restrictions and connection limits, then correlate a server event | The relay cannot inspect commands or verify MFA. |
| [RDP](ROADMAP.md#f1) | Source and connection controls, authentication events where integrated | Encrypted sessions hide prompts, commands and outcomes from a generic proxy. |
| [SMTP, IMAP and POP3](docs/MAIL.md) | Check STARTTLS, queue delay, login and metadata sync | The relay sees connection metadata only. |
| [DNS](docs/DNS.md) | Test UDP and TCP replies in Services | Only synthetic .test names and a limited record set. |
| [SIP](ROADMAP.md#f2) | Check call signaling | Voice media need separate treatment. |
| [LDAP, SNMP and MQTT](docs/TRANSPORT.md#infrastructure-visibility-matrix) | Verify peer admission and protocol exchanges | The relay sees transport metadata only. |
| [Other TCP and UDP](ROADMAP.md#f3) | [Loopback peer restrictions, idle expiry and session limits](docs/TRANSPORT.md) | No claim of application inspection until a module passes compatibility tests. |

The first [application profile](ROADMAP.md#p2) covers IIS. [Later profiles](ROADMAP.md#f7) cover WordPress, Nextcloud, Exchange and RD Gateway. Each publishes its tested versions, expected workflows, unsupported paths and fallback instructions. Enabling a profile starts a review in monitor mode.

## Threat feeds and optional AI

[Offline updates and recalls](docs/OFFLINE.md) support locally supplied KEV, OSV and EPSS files. An administrator can inspect the signer and expiry, preview a replacement and withdraw a shared snapshot. Receipts and recall lists stay in each workspace. The dashboard distinguishes captured evidence from current source status.

The pilot starts with an independent public catalog and a vendor feed. Candidate sources include [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [Microsoft MSRC](https://msrc.microsoft.com/update-guide/). Each adapter needs a freshness check and a review of redistribution rights before use.

An advisory should produce one of three outcomes.

- **Candidate rule.** There is enough evidence to propose a narrow match. The candidate still needs tests and operator approval.
- **Access recommendation.** A temporary source restriction may be more appropriate when the application traffic is opaque.
- **No reliable gateway mitigation.** Keep the issue open for the service owner. Explain why the gateway cannot cover it.

## Optional AI roles

These responsibilities can be assigned to different local models. The entire workflow must also work with AI disabled.

[Optional provider reviews](docs/AI_REVIEW.md) use five boolean inputs, customer-specific limits and a local fallback.

| Role | Output for the operator |
| --- | --- |
| Researcher | Source-linked summary of affected versions, required visibility and conflicting claims |
| Rule author | A narrow candidate with assumptions, limits and an expiry proposal |
| Independent reviewer | A separate assessment of scope, unsupported assumptions and possible false positives |
| Compatibility reviewer | Critical application workflows that need deterministic regression tests |
| Incident analyst | A draft timeline and follow-up questions based on approved, de-identified summaries |

Keep model identities, citations, disagreements and missing reviews visible. An operator must resolve objections and approve the scoped rule after independent checks. Models cannot sign, publish, restrict access or confirm compromise. Manual imports follow the same validation and approval process.

## What the operator should be able to report

For one advisory, show potentially affected customers, stale inventories, enforcement status, bypasses and residual exposure. Show the last successful validation and the next patch review beside each service. A high block count alone says little about whether the service is safe.

See [the MSP track](ROADMAP.md#f4) for integration work and [the pilot review](ROADMAP.md#p6) for the evidence required before a build is offered.
