# pr0tect roadmap

<!-- Generated from docs/roadmap.json by scripts/dev_status.py -->

The first pilot covers one web service in a lab. Phases P1 through P6 build on each other. The later tracks can proceed independently after the pilot review. These are acceptance criteria, with no promised dates.

[Overview](README.md) · [Feature plan](FEATURES.md) · [Scoring](docs/DEVELOPMENT_STATUS.md) · [Source inventory](docs/roadmap.json)

## Pilot scope

Dev measures implementation, Test measures automated and lab evidence, and Ready measures production use.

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

## Later work

Each later track needs its own compatibility and release review.

- [F1 · Remote access and authentication](#f1) (5 items)
- [F2 · Mail, DNS and voice](#f2) (4 items)
- [F3 · Other network services](#f3) (4 items)
- [F4 · MSP management and integrations](#f4) (8 items)
- [F5 · Deployment and availability](#f5) (4 items)
- [F6 · Optional intelligence exchange](#f6) (4 items)

## Acceptance criteria

Each row lists development, testing and readiness in that order. Evidence follows its phase when recorded. A blocked item cannot earn readiness credit.

<a name="p1"></a>

## P1 · Service inventory and access

Agree on what the pilot can see and change before it handles traffic.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P1-01 | Service record | Save the service owner, public hostname, upstream, product, version source and review date. Flag incomplete records. | 0% / 0% / 0% |
| P1-02 | Exposure mapping | Separate public and private listeners. Show whether alternate routes can bypass the gateway and record how the owner checked them. | 0% / 0% / 0% |
| P1-03 | Operator access | Require MFA for privileged access. Verify that a viewer can read a policy but cannot change or promote it. | 0% / 0% / 0% |
| P1-04 | Policy history | Record the author, reason and previous revision for each change. Reject edits based on an outdated revision. | 0% / 0% / 0% |
| P1-05 | Secrets and certificates | Keep private keys out of exports and logs. Rotate a test certificate without interrupting the active service. | 0% / 0% / 0% |
| P1-06 | Safe defaults | A fresh installation exposes no management listener to the public network and starts new services in monitor mode. | 0% / 0% / 0% |

**Exit criterion** · A second operator can reproduce the configuration and confirm which service is in scope.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="p2"></a>

## P2 · Web gateway and service policies

Route one test site through the gateway with blocking disabled.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P2-01 | Reverse proxy | Route only configured hostnames to approved upstreams. Reject unknown hosts and validate upstream TLS identities. | 0% / 0% / 0% |
| P2-02 | Web server compatibility | Record separate IIS, Apache and Nginx lab results for redirects, cookies, long requests and uploads. | 0% / 0% / 0% |
| P2-03 | HTTP semantics | Test HTTP/1.1 and HTTP/2 handling. Reject ambiguous requests consistently and document unsupported upgrades. | 0% / 0% / 0% |
| P2-04 | Web rule engine | Load a pinned web ruleset, record its version and show the rule ID and service for each match. | 0% / 0% / 0% |
| P2-05 | API policies | Apply method, route, body size and content type policies independently to two API endpoints. | 0% / 0% / 0% |
| P2-06 | Inspection limits | Bound body buffering, decompression, parsing time and concurrency. Report skipped inspection without declaring it clean. | 0% / 0% / 0% |
| P2-07 | Source policy | Test trusted proxy handling, IPv4 and IPv6 allowlists, reputation feeds, country restrictions and unknown locations. | 0% / 0% / 0% |
| P2-08 | Request limits | Verify service and route limits with bursty legitimate traffic and clients sharing a public IP. | 0% / 0% / 0% |

**Exit criterion** · A representative web workload runs without unexpected changes to response codes, headers or bodies.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="p3"></a>

## P3 · Threat intelligence and matching

Match an advisory to a specific service and show the evidence behind the decision.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P3-01 | Feed adapters | Import two independent sources, starting with a vendor feed and CISA KEV. Track source, terms, timestamp and retrieval status. | 0% / 0% / 0% |
| P3-02 | Hourly refresh | Support scheduled and manual refreshes. Retain the last valid dataset on failure and display its age. | 0% / 0% / 0% |
| P3-03 | Advisory history | Deduplicate records by identifiers and aliases. Preserve revisions, conflicts and withdrawals. | 0% / 0% / 0% |
| P3-04 | Version matching | Test affected ranges, vendor backports and unknown versions. Show the evidence used for each decision. | 0% / 0% / 0% |
| P3-05 | Prioritization | Separate known exploitation, likelihood estimates and severity from local exposure. Missing inputs remain visible. | 0% / 0% / 0% |
| P3-06 | Coverage report | Distinguish affected, unknown and unaffected versions from whether a rule is absent, observing, enforcing or expired. | 0% / 0% / 0% |

**Exit criterion** · A test advisory identifies the affected service, leaves an unrelated service alone and flags a missing version for review.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="p4"></a>

## P4 · Rule authoring and validation

Turn advisory evidence into a candidate that can be rejected independently of its author.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P4-01 | Manual import | Review an existing signature and complete the rule workflow with all model providers disabled. | 0% / 0% / 0% |
| P4-02 | Model isolation | Run a local provider with network access disabled. Verify that untrusted advisory text cannot invoke tools or change policy. | 0% / 0% / 0% |
| P4-03 | Independent review | Store separate model identifiers, candidate scope, objections and unresolved assumptions. Flag missing reviews. | 0% / 0% / 0% |
| P4-04 | Data minimization | Restrict model input to approved advisory fields and synthetic cases. Confirm that customer payloads and credentials are absent. | 0% / 0% / 0% |
| P4-05 | Rule format | Validate a restricted, versioned rule format. Reject unknown actions, missing scope, unsupported fields and invalid expirations. | 0% / 0% / 0% |
| P4-06 | Regression suite | Use isolated fixtures with expected positives and legitimate logins, uploads and API requests. Record false positives and missed cases. | 0% / 0% / 0% |
| P4-07 | Cost limits | Measure worst-case rule time and memory on bounded samples. Quarantine candidates that exceed the agreed budget. | 0% / 0% / 0% |
| P4-08 | Bundle verification | Sign approved bundles separately from generation. Reject tampering, unexpected issuers and stale revisions. | 0% / 0% / 0% |

**Exit criterion** · An invalid or excessively broad candidate cannot reach enforcement even if both models approve it.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="p5"></a>

## P5 · Enforcement and recovery

Move from observation to a narrowly approved block with a reliable way back.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P5-01 | Monitor mode | Record what would have matched without denying a request. Show counts and observation windows by service and revision. | 0% / 0% / 0% |
| P5-02 | Promotion approval | Display a policy diff and test results. Bind approval to the exact service, rule digest and time window. | 0% / 0% / 0% |
| P5-03 | Staged rollout | Allow one selected service to enforce while a second remains in monitor mode. Reject scope expansion without a new approval. | 0% / 0% / 0% |
| P5-04 | Health checks | Compare request spikes, traffic drops, errors, latency and synthetic health checks against a baseline. Mark insufficient data explicitly. | 0% / 0% / 0% |
| P5-05 | Rollback | Trigger a controlled regression, restore the previous known-good bundle and record the reason. Prevent automatic reactivation. | 0% / 0% / 0% |
| P5-06 | Emergency controls | Disable a single rule locally during a management outage without turning off unrelated protections. | 0% / 0% / 0% |
| P5-07 | Exception expiry | Require an owner and end time for exceptions. Restore the previous behavior on expiry and log the change. | 0% / 0% / 0% |
| P5-08 | Patch follow-up | Match fresh patch evidence to the advisory, recheck exposure and require a retirement decision before removing the rule. | 0% / 0% / 0% |

**Exit criterion** · Demonstrate a false positive, restore service and reconstruct every change from the audit history.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="p6"></a>

## P6 · Pilot operations and release review

Prove the gateway can be operated, observed and removed in an isolated environment.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| P6-01 | Event privacy | Verify in-memory inspection, redacted event fields, log rotation and retention limits using synthetic sensitive values. | 0% / 0% / 0% |
| P6-02 | Operator reporting | Export a service-level timeline linking advisory, tests, decision, rule revision, rollback and unresolved coverage. | 0% / 0% / 0% |
| P6-03 | Notifications | Deduplicate repeated events, deliver a recovery notice and test bounded retries when the destination is offline. | 0% / 0% / 0% |
| P6-04 | Outage handling | Test controller, feed, model, disk and upstream failures. Document the observed client response for each failure mode. | 0% / 0% / 0% |
| P6-05 | Capacity testing | Publish hardware, workload, throughput, memory, CPU and p50, p95 and p99 latency with inspection enabled and disabled. | 0% / 0% / 0% |
| P6-06 | Install and upgrade | Repeat a clean install, in-place upgrade and reversal on a supported Linux VM. Publish exact prerequisites. | 0% / 0% / 0% |
| P6-07 | Backup and restore | Restore configuration, trust material and policies on a fresh isolated host. Verify that stale policies stay inactive. | 0% / 0% / 0% |
| P6-08 | Release review | Publish a dependency inventory, signed build checks, independent review findings, support limits and unresolved release blockers. | 0% / 0% / 0% |

**Exit criterion** · Publish reproducible lab results, supported configurations, open risks and recovery instructions before offering a pilot build.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f1"></a>

## F1 · Remote access and authentication

Extend the policy model to remote access after the web pilot.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F1-01 | SSH | Validate source restrictions, connection limits and authentication event correlation without collecting credentials. | 0% / 0% / 0% |
| F1-02 | RDP | Test native client compatibility, source policies and session metadata. Show when the gateway cannot see authentication outcomes. | 0% / 0% / 0% |
| F1-03 | RD Gateway | Validate HTTPS transport, long-lived sessions and optional UDP paths separately. Mark unverified paths as uncovered. | 0% / 0% / 0% |
| F1-04 | Authentication signals | Correlate trusted failure events, detect repeated failures and apply time-limited restrictions with shared-IP safeguards. | 0% / 0% / 0% |
| F1-05 | Identity integration | Verify MFA at supported identity boundaries. Preview restricted access, test timed recovery and identify unsupported clients. | 0% / 0% / 0% |

**Exit criterion** · Publish separate compatibility and visibility results for each supported client and transport.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f2"></a>

## F2 · Mail, DNS and voice

Introduce one protocol parser at a time with its own compatibility tests.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F2-01 | SMTP | Test relay compatibility, command sequencing, STARTTLS transitions and mail queue health without storing message bodies. | 0% / 0% / 0% |
| F2-02 | IMAP and POP3 | Measure login and synchronization behavior over supported TLS modes. Document where only connection metadata is visible. | 0% / 0% / 0% |
| F2-03 | DNS | Check request format, response handling and policy exceptions across UDP and TCP. Verify large valid responses. | 0% / 0% / 0% |
| F2-04 | SIP | Validate registration and call signaling with a lab PBX. Keep media payloads out of inspection logs. | 0% / 0% / 0% |

**Exit criterion** · Each published profile states exactly what it parses before and after encryption.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f3"></a>

## F3 · Other network services

Offer a clearly labeled network policy when a service has no application parser.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F3-01 | TCP and UDP | Test allowed peers, session limits, idle expiry and behavior after a gateway restart for both transports. | 0% / 0% / 0% |
| F3-02 | VPN and encrypted tunnels | Evaluate WireGuard, IPsec and OpenVPN compatibility. Report outer connection controls separately from tunnel contents. | 0% / 0% / 0% |
| F3-03 | Database and file services | Evaluate restrictions for database, SFTP and SMB listeners on private networks. Document protocol-specific gaps. | 0% / 0% / 0% |
| F3-04 | Infrastructure and IoT | Evaluate LDAP, SNMP and MQTT individually. Publish a tested visibility matrix before advertising any deep inspection. | 0% / 0% / 0% |

**Exit criterion** · A coverage report distinguishes connection controls from verified application inspection.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f4"></a>

## F4 · MSP management and integrations

Coordinate protection across sites with explicit tenant boundaries.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F4-01 | Tenant isolation | Scope users, technicians, service accounts, secrets, policy bundles and audits to their assigned customers. | 0% / 0% / 0% |
| F4-02 | Policy templates | Preview inherited settings, customer overrides and proposed changes before a staged fleet rollout. | 0% / 0% / 0% |
| F4-03 | Agit8or Connect | Verify pairing, limited permissions, signed events, replay rejection and revocation before enabling any connector. | 0% / 0% / 0% |
| F4-04 | Clientst0r | Map an event to Customer 360, open one incident per condition and update the ticket on recovery. | 0% / 0% / 0% |
| F4-05 | Rem0te | Import approved inventory and patch evidence with timestamps. Treat stale data as unknown. | 0% / 0% / 0% |
| F4-06 | OPNManager | Test approved, expiring firewall actions and rollback separately on OPNsense and pfSense where supported. | 0% / 0% / 0% |
| F4-07 | m0nitor | Link gateway health changes to network observations without sharing raw request contents. | 0% / 0% / 0% |
| F4-08 | Client reporting | Export a per-customer summary of exposed services, coverage gaps, temporary rules and outstanding updates. | 0% / 0% / 0% |

**Exit criterion** · A two-customer test proves that actions, secrets, exports and alerts cannot cross customer boundaries.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f5"></a>

## F5 · Deployment and availability

Expand deployment choices after the pilot has a repeatable recovery procedure.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F5-01 | Virtual appliances | Validate fresh provisioning and restore on Proxmox, Hyper-V and VMware independently. | 0% / 0% / 0% |
| F5-02 | Container deployment | Publish a least-privilege configuration for supported proxy modes and document networking limits. | 0% / 0% / 0% |
| F5-03 | High availability | Test failover, network partitions, policy consistency and service restoration across a redundant pair. | 0% / 0% / 0% |
| F5-04 | Disconnected operation | Import signed updates offline, handle key rotation and warn about stale feeds without requiring cloud registration. | 0% / 0% / 0% |

**Exit criterion** · Document supported topologies and recovery times for each tested platform.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)

<a name="f6"></a>

## F6 · Optional intelligence exchange

Share useful signals without depending on a central service.

| ID | Capability | Acceptance criterion | Dev / Test / Ready |
| --- | --- | --- | --- |
| F6-01 | Opt-in sharing | Show operators the exact outgoing fields before enabling a destination. Verify that identifying fields are excluded. | 0% / 0% / 0% |
| F6-02 | Abuse resistance | Quarantine duplicate, conflicting or untrusted submissions. Require independent corroboration and local tests. | 0% / 0% / 0% |
| F6-03 | Distribution and recall | Sign vetted updates, support revocation and test recovery from a compromised publishing key. | 0% / 0% / 0% |
| F6-04 | Hosted AI providers | Allow explicit provider selection and enforce per-customer data limits, spending ceilings and a local fallback. | 0% / 0% / 0% |

**Exit criterion** · A clean install sends no telemetry. Revoking participation stops future sends and clears pending submissions.

[Back to pilot scope](#pilot-scope) · [Later work](#later-work)
