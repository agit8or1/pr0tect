# pr0tect feature plan

[Overview](README.md) · [Roadmap](ROADMAP.md) · [Architecture](docs/ARCHITECTURE.md)

**Everything on this page is planned.** The first pilot will ask whether an operator can protect a web service temporarily, measure the impact and remove the protection safely after patching.

## A service profile

A profile brings the service owner, software inventory, exposure and policies together. The operator should be able to answer the following questions without searching several systems.

| Decision | Information needed |
| --- | --- |
| Who needs access? | Approved sources, countries, identities where available and time-limited exceptions |
| What can the gateway inspect? | Listener, protocol, encryption boundary, trusted proxies and any uninspected paths |
| Is the software affected? | Version, evidence date, vendor advisory and uncertainties |
| What is actually active? | Applied policy revision, mode, last successful check, expiration and recent health |
| Who can make a change? | Scoped roles, approval history and recovery access |

An unknown version must stay visible. A rule can cover only part of an advisory, and a service may still be reachable by another route. Preserve those gaps in the report even when a rule is active.

## Protection modes

The first two modes form the web pilot. The third needs an agreed recovery path and separate access tests.

| Mode | Expected behavior |
| --- | --- |
| Monitor | Count potential blocks and show the matching rule. Forward otherwise valid requests. |
| Enforce | Apply only approved rules for the selected service. Keep proposed changes in monitor mode. |
| Restricted access, later | Limit access to previously verified sources during a maintenance window. Preview the effect on administrators and health checks first. |

A rule exception needs a reason, owner and expiry time. Disabling a rule should preserve the rest of the policy.

## Protocol coverage

Connection controls can restrict who connects and how often. Application controls require a compatible parser and visibility into the exchange. The gateway should state the level it actually delivers for each listener.

| Target | Intended control | Limit to disclose |
| --- | --- | --- |
| [HTTP and HTTPS](ROADMAP.md#p2) | Web application firewall rules, route limits and API policies | HTTPS inspection requires TLS termination. Large or unsupported bodies may be only partially inspected. |
| [RD Gateway](ROADMAP.md#f1) | Source policy and session health with trusted gateway events | HTTPS transport does not guarantee visibility into the desktop session or UDP path. |
| [RDP and SSH](ROADMAP.md#f1) | Source and connection controls, authentication events where integrated | Encrypted sessions hide prompts, commands and outcomes from a generic proxy. |
| [SMTP, IMAP and POP3](ROADMAP.md#f2) | Validate supported exchanges and correlate login events | Record where visibility stops after an encryption upgrade. |
| [DNS and SIP](ROADMAP.md#f2) | Separate protocol checks for queries and signaling | Encrypted DNS and voice media need separate treatment. |
| [Other TCP and UDP](ROADMAP.md#f3) | Peer restrictions, rate limits and session accounting | No claim of application inspection until a module passes compatibility tests. |

## Threat feeds and optional AI

The pilot starts with an independent public catalog and a vendor feed. Candidate sources include [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [Microsoft MSRC](https://msrc.microsoft.com/update-guide/). Each adapter needs a freshness check and a review of redistribution rights before use.

An advisory should produce one of three outcomes.

- **Candidate rule.** There is enough evidence to propose a narrow match. The candidate still needs tests and operator approval.
- **Access recommendation.** A temporary source restriction may be more appropriate when the application traffic is opaque.
- **No reliable gateway mitigation.** Keep the issue open for the service owner. Explain why the gateway cannot cover it.

Two models may propose and critique the first outcome. A disagreement should go to the reviewer. Manual imports follow the same checks. An optional community signal will carry no authority to activate a rule.

## What the operator should be able to report

For one advisory, show potentially affected customers, stale inventories, enforcement status, bypasses and residual exposure. Show the last successful validation and the next patch review beside each service. A high block count alone says little about whether the service is safe.

See [the MSP track](ROADMAP.md#f4) for integration work and [the pilot review](ROADMAP.md#p6) for the evidence required before a build is offered.
