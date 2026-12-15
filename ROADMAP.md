# pr0tect roadmap

<!-- Generated from docs/roadmap.json by scripts/dev_status.py -->

The first pilot covers one web service in a lab. Additional synthetic fixtures test isolation and rollout. Phases P1 through P6 build on each other. Tracks F1 through F8 cover the broader product. These are acceptance criteria, with no promised dates.

[Overview](README.md) · [Feature plan](FEATURES.md) · [Scoring](docs/DEVELOPMENT_STATUS.md) · [Source inventory](docs/roadmap.json)

<a name="pilot-scope"></a>

## Project scope

Dev and Test track implementation and validation. Pilot ready requires a recorded review. Production use requires separate field evidence. See the [pilot scenarios and targets](docs/PILOT.md).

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

<a name="later-work"></a>

## Product tracks

Each additional track needs its own compatibility and release review.

- [F1 · Remote access and authentication](#f1) (5 items)
- [F2 · Mail, DNS and voice](#f2) (4 items)
- [F3 · Other network services](#f3) (4 items)
- [F4 · MSP management and integrations](#f4) (8 items)
- [F5 · Deployment and availability](#f5) (5 items)
- [F6 · Optional intelligence exchange](#f6) (4 items)
- [F7 · Application profiles](#f7) (4 items)
- [F8 · Certificate management across services](#f8) (3 items)

## Acceptance criteria

Each row lists development, testing, pilot readiness and production use in that order. Evidence follows its phase when recorded. An open blocker suspends both readiness and production credit.

<a name="p1"></a>

## P1 · Service inventory and access

Agree on what the pilot can see and change before it handles traffic.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P1-01 | Service record | Save the service owner, public hostname, upstream, product, version source and review date. Flag incomplete records. | 100% / 100% / 0% / 0% |
| P1-02 | Exposure mapping | Separate public and private listeners. Show whether alternate routes can bypass the gateway and record how the owner checked them. | 100% / 100% / 0% / 0% |
| P1-03 | Operator access | Require MFA for privileged access. Verify that a viewer can read a policy but cannot change or promote it. | 100% / 100% / 0% / 0% |
| P1-04 | Policy history | Record the author, reason and previous revision for each change. Reject edits based on an outdated revision. | 100% / 100% / 0% / 0% |
| P1-05 | Secrets and certificates | Keep private keys out of exports and logs. Rotate a test certificate without interrupting the active service. | 100% / 100% / 0% / 0% |
| P1-06 | Safe defaults | A fresh installation exposes no management listener to the public network and starts new services in monitor mode. | 100% / 100% / 0% / 0% |
| P1-07 | Tenant isolation | Bind services, users, jobs, signing scope, caches, events and exports to one tenant. Reject cross-tenant requests and missing scope using two isolated fixtures. | 100% / 100% / 0% / 0% |
| P1-08 | Service fingerprinting | Import approved inventory and configuration snapshots. Reconcile product, component, build, source and observation time. Flag stale or conflicting evidence for review. | 100% / 100% / 0% / 0% |
| P1-09 | Certificate lifecycle | Automate issuance and renewal with a test issuer. Alert on impending expiry, failed renewal or upstream identity mismatch. Retain the last valid certificate when replacement fails. | 100% / 100% / 0% / 0% |
| P1-10 | Add service wizard | Guide an operator through HTTPS setup, test trust, routing and monitoring before save, reject stale approvals and verify local startup, retest and stop. | 100% / 100% / 0% / 0% |

**Exit criterion** · A second operator can reproduce the service profile, verify its ownership and demonstrate that a second test tenant cannot read or change it.

### Evidence for P1

- **P1-01 (development)** [Service profiles](pr0tect/profile.py) and [SQLite revision storage](pr0tect/store.py).
- **P1-01 (ci)** Profile validation, draft gaps and CLI round trip. [Local automated check record](docs/INVENTORY.md#automated-check-record).
- **P1-01 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Missing owner identified and completed profile retained.
- **P1-02 (development)** [Listener declarations and bypass review](pr0tect/profile.py) with a [per-service report](pr0tect/report.py).
- **P1-02 (ci)** Public, private, direct and unknown routes with check notes. [Local automated check record](docs/INVENTORY.md#automated-check-record).
- **P1-02 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Public and private routes distinguished, direct route flagged and rechecked.
- **P1-03 (development)** [Operator enrollment and login](pr0tect/access.py), scoped roles and revocation. The local OS owner remains trusted.
- **P1-03 (ci)** [Local automated checks](docs/INVENTORY.md#automated-check-record) with synthetic operator and tenant fixtures.
- **P1-03 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · MFA replay and viewer changes refused.
- **P1-04 (development)** [Monitor policies](pr0tect/policy.py) and [transactional history](pr0tect/store.py) preserve revisions and reject stale updates.
- **P1-04 (ci)** [Local automated checks](docs/INVENTORY.md#automated-check-record) with synthetic operator and tenant fixtures.
- **P1-04 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Revision history persisted and stale edit refused.
- **P1-05 (development)** [TLS implementation](pr0tect/certificates.py) · Private key handling and validated context rotation.
- **P1-05 (ci)** [Loopback TLS and recovery checks](docs/TLS_LAB.md#evidence).
- **P1-05 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Live HTTP/2 connections continued across renewal and key material stayed private.
- **P1-06 (development)** [Local CLI](pr0tect/__main__.py) opens no management listener. Profiles and policies only accept monitor mode.
- **P1-06 (ci)** [Local automated checks](docs/INVENTORY.md#automated-check-record) with synthetic operator and tenant fixtures.
- **P1-06 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Fresh workspace opened no listener and the gateway started on loopback in monitor mode.
- **P1-07 (development)** [Tenant-scoped storage](pr0tect/store.py) binds identities, services, jobs, review keys, caches, events and exports. Workspaces have separate databases.
- **P1-07 (ci)** [Local automated checks](docs/INVENTORY.md#automated-check-record) with synthetic operator and tenant fixtures.
- **P1-07 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Two workspaces isolated operators, services, signed jobs, caches, events and reports.
- **P1-08 (development)** [Snapshot inspection](pr0tect/profile.py) and [exact input approval](pr0tect/store.py) retain conflicting and stale inventory and configuration facts.
- **P1-08 (ci)** [Local automated checks](docs/INVENTORY.md#automated-check-record) with synthetic operator and tenant fixtures.
- **P1-08 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Stale and conflicting observations reconciled in an approved revision.
- **P1-09 (development)** [Certificate lifecycle](docs/TLS_LAB.md) includes automatic private issuance, renewal and verified hot reload of externally issued PEM chains with separate upstream trust.
- **P1-09 (ci)** [Loopback TLS and recovery checks](docs/TLS_LAB.md#evidence).
- **P1-09 (lab)** [Linux acceptance](docs/INVENTORY.md#linux-acceptance) · Failed renewal retained the valid identity and a near-expiry fixture caused a new certificate to be issued.
- **P1-10 (development)** [Dashboard and administrator CLI](docs/SERVICE_WIZARD.md) use one staged gateway and a single transaction for the approved records.
- **P1-10 (ci)** [Eight tests](scripts/test_onboarding.py) cover monitor startup, rollback, conflicts, failed checks, cancellation and expired or revoked approvals.
- **P1-10 (lab)** [Loopback verification](docs/SERVICE_WIZARD.md#verification) exercised desktop and mobile flows plus a saved CLI configuration. [Automatic checks](scripts/test_health_watch.py) track failure and recovery in an [isolated outage exercise](scripts/health_lab.py).

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="p2"></a>

## P2 · Web gateway and service policies

Route one test site through the gateway with blocking disabled.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P2-01 | Reverse proxy | Route only configured hostnames to approved upstreams. Reject unknown hosts and validate upstream TLS identities. | 100% / 100% / 0% / 0% |
| P2-02 | Web server compatibility | Record separate IIS, Apache and Nginx lab results for redirects, cookies, long requests and uploads. | 100% / 100% / 0% / 0% |
| P2-03 | HTTP semantics | Test HTTP/1.1 and HTTP/2 handling. Reject ambiguous requests consistently and document unsupported upgrades. | 100% / 100% / 0% / 0% |
| P2-04 | Web rule engine | Load a pinned web ruleset, record its version and show the rule ID and service for each match. | 100% / 100% / 0% / 0% |
| P2-05 | API policies | Apply method, route, body size and content type policies independently to two API endpoints. | 100% / 100% / 0% / 0% |
| P2-06 | Inspection limits | Bound body buffering, decompression, parsing time and concurrency. Report skipped inspection without declaring it clean. | 100% / 100% / 0% / 0% |
| P2-07 | Source policy | Test trusted proxy handling, IPv4 and IPv6 allowlists, reputation feeds, country restrictions and unknown locations. | 100% / 100% / 0% / 0% |
| P2-08 | Request limits | Verify service and route limits with bursty legitimate traffic and clients sharing a public IP. | 100% / 100% / 0% / 0% |
| P2-09 | Application baselines | Learn route, method, size and request rate distributions from an approved window per service. Flag low sample counts and behavior changes. Require review before replacing a baseline. | 100% / 100% / 0% / 0% |
| P2-10 | IIS application profile | Version an IIS profile with declared authentication, redirect, upload and API workflows. Test supported versions and publish the exclusions. Track RD Gateway separately. | 100% / 100% / 0% / 0% |
| P2-11 | Custom monitor rules | Preview and save endpoint rules for method, media type or size. Compare synthetic results without forwarding, trace a saved revision offline and reject stale approvals. | 100% / 100% / 0% / 0% |
| P2-12 | JSON request validation | Validate flat JSON fields on an exact method and route, record unavailable inspection and show a signature pause that leaves valid requests unaffected across two workers. | 100% / 100% / 0% / 0% |

**Exit criterion** · A representative web workload runs without unexpected changes to response codes, headers or bodies.

### Evidence for P2

- **P2-01 (development)** The [loopback proxy](pr0tect/gateway.py) requires a configured host and a verified HTTPS origin.
- **P2-01 (ci)** [Automated loopback tests](docs/GATEWAY.md#automated-evidence) on the supported HTTP/1.1 subset.
- **P2-01 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · An unrelated CA caused a 502 with no application request forwarded. A different hostname returned 421.
- **P2-02 (development)** [Compatibility fixtures](scripts/server_lab/check.py) compare each HTTPS server directly and through the gateway.
- **P2-02 (ci)** [Automated server checks](https://github.com/agit8or1/pr0tect/actions/runs/49161575107) verified status, headers and bodies.
- **P2-02 (lab)** [December 13 server matrix](docs/GATEWAY.md#workflow-compatibility) passed 18 of 18 comparisons on three server versions.
- **P2-03 (development)** [HTTP/2 over TLS](pr0tect/http2.py) and [HTTP/1.1](pr0tect/transport.py) share authority, method, path and request limits. Single exchange per connection. Unsupported upgrades are rejected.
- **P2-03 (ci)** [Protocol tests](scripts/test_gateway.py) cover ambiguous lengths, unsupported methods, independent TLS negotiation, response cookies, upload flow control and rotation.
- **P2-03 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · HTTP/1.1 and HTTP/2 duplicate length checks returned 400. An unsupported upgrade was rejected.
- **P2-04 (development)** The [monitor](pr0tect/monitor.py) checks the pinned ruleset digest and records its version and matched IDs per service. Rules cover metadata only.
- **P2-04 (ci)** [Automated loopback tests](docs/GATEWAY.md#automated-evidence) on the supported HTTP/1.1 subset.
- **P2-04 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · Checked the pinned ruleset digest, service, revision and matching WEB rule identifiers.
- **P2-05 (development)** The [two example API routes](examples/portal-policy.json) have independent method, size and media type decisions in monitor mode.
- **P2-05 (ci)** [Automated loopback tests](docs/GATEWAY.md#automated-evidence) on the supported HTTP/1.1 subset.
- **P2-05 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · Method, size and media checks were isolated across preview and publish routes.
- **P2-06 (development)** [Inspection limits](docs/GATEWAY.md#scope-and-limits) cap input, gzip expansion, concurrency and exchange time. Skipped checks remain visible. Sustained load testing is pending.
- **P2-06 (ci)** [Gateway checks](scripts/test_gateway.py) cover size boundaries, incomplete gzip, wire fidelity, timeouts, overload and explicit gaps.
- **P2-06 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · Request, expansion, deadline and admission limits held. A new request succeeded after saturation.
- **P2-07 (development)** [Reviewed reputation imports](pr0tect/sources.py) bind IP/CIDR snapshots to their source, scope, digest, policy revision and expiry. Stale inputs produce an inspection gap.
- **P2-07 (ci)** [Source policy tests](scripts/test_sources.py) cover feed parsing, expiry, stale approvals, both address families, trusted chains and unknown countries.
- **P2-07 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · Trusted and untrusted peer cases exercised two address families, an approved reputation list, country rules and unknown-location handling.
- **P2-08 (development)** [Aggregate service and route budgets](docs/GATEWAY.md#source-and-rate-checks) record bursts without denying traffic or penalizing a shared address.
- **P2-08 (ci)** [Offline source checks](scripts/test_sources.py) and [gateway observations](scripts/test_gateway.py).
- **P2-08 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · One shared client address reached the route limit across both workers. Other routes retained their service allowance.
- **P2-09 (development)** [Application baselines](pr0tect/baseline.py) compare approved per-service windows and flag changes to route, method, size and request rate distributions.
- **P2-09 (ci)** [Window and approval tests](scripts/test_baseline.py) cover sample limits, reapproval, evidence loss and permissions.
- **P2-09 (lab)** [Two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) · 58 exchanges across two TLS protocols showed all four distribution changes. Low evidence and the wrong approval were refused.
- **P2-10 (development)** [IIS portal v1](docs/GATEWAY.md#workflow-compatibility) covers six declared workflows and documents exclusions.
- **P2-10 (ci)** [Synthetic HTTPS checks](scripts/test_compatibility.py) verify the opt-in marker, response contract, discrepancy detection and redacted evidence.
- **P2-10 (lab)** [IIS 10.0 on Windows Server 2022](https://github.com/agit8or1/pr0tect/actions/runs/49161575107/job/151231479557) passed all six checks against a private ASP.NET handler.
- **P2-11 (development)** [Rule editor](pr0tect/ui/custom.js) and [offline evaluator](pr0tect/trace.py) reuse the gateway monitor.
- **P2-11 (ci)** [Policy review tests](scripts/test_custom.py) check exact matches, one-use reviews, revision changes and read-only tracing.
- **P2-11 (lab)** [Local review](docs/CUSTOM_RULES.md#lab-verification) covered create, change, removal, revision selection and a scoped pause.
- **P2-12 (development)** [JSON contract checks](pr0tect/custom.py) validate required keys and types with a 64 KiB ceiling.
- **P2-12 (ci)** [Contract and worker tests](scripts/test_custom.py) exercise type boundaries, duplicate names, gaps and shared triggers.
- **P2-12 (lab)** [HTTP/1.1 and HTTP/2](docs/CUSTOM_RULES.md#lab-verification) returned 503 on the third repeat and 200 on valid requests. [40 workers](docs/CUSTOM_RULES.md#40-worker-verification) shared a single pause and release.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="p3"></a>

## P3 · Threat intelligence and exposure history

Match advisories to service versions and review earlier events within the limits of the retained evidence.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P3-01 | Feed adapters | Import two independent sources, starting with a vendor feed and CISA KEV. Track source, terms, timestamp and retrieval status. | 100% / 100% / 0% / 0% |
| P3-02 | Hourly refresh | Support scheduled and manual refreshes. Retain the last valid dataset on failure and display its age. | 100% / 100% / 0% / 0% |
| P3-03 | Advisory history | Deduplicate records by identifiers and aliases. Preserve revisions, conflicts and withdrawals. | 100% / 100% / 0% / 0% |
| P3-04 | Version matching | Test affected ranges, vendor backports and unknown versions. Show the evidence used for each decision. | 100% / 100% / 0% / 0% |
| P3-05 | Prioritization | Separate known exploitation, likelihood estimates and severity from local exposure. Missing inputs remain visible. | 100% / 100% / 0% / 0% |
| P3-06 | Coverage report | Report affected, unaffected or unknown version status separately from policy mode, mitigation coverage, investigation and patch verification. Show the reason and timestamp for each. | 100% / 100% / 0% / 0% |
| P3-07 | Historical exposure analysis | Run a new or revised advisory against retained metadata and time-matched inventory. Find a known earlier event, exclude unrelated services and report missing fields, gaps and the earliest observed match. | 100% / 100% / 0% / 0% |
| P3-08 | Mitigation effectiveness | Test complete coverage within a declared scope, partial coverage, unverified coverage and unavailable mitigation. Account for alternate paths, missing checks, expired policy and skipped inspection. | 100% / 100% / 0% / 0% |

**Exit criterion** · A synthetic advisory finds an earlier event and an inventory gap. The report distinguishes a lead from confirmed compromise and shows what the available data cannot resolve.

### Evidence for P3

- **P3-01 (development)** [Local KEV, OSV and EPSS adapters](docs/ADVISORIES.md#supported-snapshots) record source, terms, digest and read status.
- **P3-01 (ci)** [Advisory tests](scripts/test_advisories.py) · Two independent fictional snapshots group into one advisory with both claims.
- **P3-01 (lab)** [IIS, Apache and Nginx](docs/ADVISORIES.md#web-server-evidence) · Three in-memory advisory sources entered each server workspace with independent provenance.
- **P3-02 (development)** [Manual and hourly file refresh](docs/ADVISORIES.md#supported-snapshots) retains the latest successful revision and its age. Publishers are retrieved separately.
- **P3-02 (ci)** [Advisory tests](scripts/test_advisories.py) · Failed reads, stale or damaged updates, unchanged content, scheduled recovery and revoked access.
- **P3-02 (lab)** [Three-server acceptance](docs/ADVISORIES.md#phase-3-acceptance) · A scheduled bad read preserved the exact original digest and age. The next scheduled update recovered.
- **P3-03 (development)** [Source revisions](pr0tect/advisories.py) group aliases, retain withdrawals and flag disagreements over exact versions, ranges and backports.
- **P3-03 (ci)** [Version and signal tests](scripts/test_versions.py) · Range disagreements plus [transitive aliases and withdrawals](scripts/test_advisories.py).
- **P3-03 (lab)** [Three-server acceptance](docs/ADVISORIES.md#phase-3-acceptance) · One transitive group retained three mirror revisions, a publisher conflict and an explicit withdrawal.
- **P3-04 (development)** [Per-instance version decisions](pr0tect/versions.py) cover semantic intervals, explicit versions, exact vendor backports and unresolved evidence.
- **P3-04 (ci)** [Version and signal tests](scripts/test_versions.py) · Boundary inclusion, prerelease order, reintroduction, mixed builds, unsupported ranges and backports.
- **P3-04 (lab)** [IIS, Apache and Nginx](docs/ADVISORIES.md#web-server-evidence) · Exact versions, an affected semantic range, a backport and a withdrawal changed version status as expected.
- **P3-05 (development)** [Independent advisory signals](docs/ADVISORIES.md#interpreting-the-review) distinguish KEV, dated EPSS estimates and vendor severity from local evidence.
- **P3-05 (ci)** [Version and signal tests](scripts/test_versions.py) · Absent, stale, conflicting and invalid inputs. An unaffected build can still have a high vendor severity.
- **P3-05 (lab)** [IIS, Apache and Nginx](docs/ADVISORIES.md#web-server-evidence) · The KEV listing, HIGH vendor severity and fictional 5.32% EPSS estimate remained separate from the local build decision.
- **P3-06 (development)** [Decision evidence](docs/ADVISORIES.md#listener-coverage) shows independent reasons and timestamps for version, policy, mitigation, investigation and patch verification.
- **P3-06 (ci)** [Review and export checks](scripts/test_advisories.py) keep earlier leads independent from a changed build and verify private offline exports.
- **P3-06 (lab)** [IIS, Apache and Nginx](docs/ADVISORIES.md#web-server-evidence) · The later unaffected build left mitigation and patch status unverified and the investigation open.
- **P3-07 (development)** [Preserved history](docs/ADVISORIES.md#historical-evidence) binds request-time inventory to the import boundary, UTC window, first and last observations and gaps.
- **P3-07 (ci)** [Advisory tests](scripts/test_advisories.py) cover isolation, discarded fields, earlier leads, later revisions, withdrawals and tamper detection.
- **P3-07 (lab)** [IIS, Apache and Nginx](docs/ADVISORIES.md#web-server-evidence) · Each target retained two earlier leads and four incomplete inspections across a version change. Withdrawal preserved the earlier review.
- **P3-08 (development)** [Listener coverage](pr0tect/coverage.py) checks the declared scope and revision. Monitor mode earns no enforcement credit.
- **P3-08 (ci)** [Isolated coverage tests](scripts/test_coverage.py) cover all four outcomes, direct paths, incomplete checks, skipped inspections, stale evidence and expiry.
- **P3-08 (lab)** [Three-server acceptance](docs/ADVISORIES.md#phase-3-acceptance) · Projected listener checks covered all four outcomes, direct paths, gaps, stale checks and expiry. The gateway stayed in monitor mode.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="p4"></a>

## P4 · Rule authoring and validation

Turn advisory evidence into a candidate that can be rejected independently of its author.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P4-01 | Manual import | Review an existing signature and complete the rule workflow with all model providers disabled. | 100% / 100% / 0% / 0% |
| P4-02 | Model isolation | Run a local provider with network access disabled. Verify that untrusted advisory text cannot invoke tools or change policy. | 100% / 100% / 0% / 0% |
| P4-03 | Independent review | Store separate model identifiers, candidate scope, objections and unresolved assumptions. Flag missing reviews. | 100% / 100% / 0% / 0% |
| P4-04 | Data minimization | Restrict model input to approved advisory fields and synthetic cases. Confirm that customer payloads and credentials are absent. | 100% / 100% / 0% / 0% |
| P4-05 | Rule format | Validate a restricted, versioned rule format. Reject unknown actions, missing scope, unsupported fields and invalid expirations. | 100% / 100% / 0% / 0% |
| P4-06 | Regression suite | Use isolated fixtures with expected positives and legitimate logins, uploads and API requests. Record false positives and missed cases. | 100% / 100% / 0% / 0% |
| P4-07 | Cost limits | Measure worst-case rule time and memory on bounded samples. Quarantine candidates that exceed the agreed budget. | 100% / 100% / 0% / 0% |
| P4-08 | Bundle verification | Sign approved bundles separately from generation. Reject tampering, unexpected issuers and stale revisions. | 100% / 100% / 0% / 0% |
| P4-09 | Signing key recovery | Rotate and revoke the pilot publisher key using an independent trust root. Reject new artifacts from the old key, verify offline recovery and prevent a restore from reviving revoked trust. | 100% / 100% / 0% / 0% |
| P4-10 | Policy simulation | Compare current and proposed decisions on identical approved fixtures and eligible historical metadata. Count new denials, new allowances, unchanged and unevaluable cases by route. Leave active policy untouched. | 100% / 100% / 0% / 0% |
| P4-11 | Optional AI roles | Exercise research, drafting, independent review, compatibility review and incident analysis on synthetic records. Require source references and record disagreements. Repeat the workflow with all models disabled. | 100% / 100% / 0% / 0% |

**Exit criterion** · An invalid or excessively broad candidate cannot reach enforcement even if both models approve it.

### Evidence for P4

- **P4-01 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Validate an imported method proposal through review and publication with the worker disabled.
- **P4-01 (ci)** [Rule validation tests](scripts/test_validation.py) · Validate an imported method proposal through review and publication with the worker disabled.
- **P4-01 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Validate an imported method proposal through review and publication with the worker disabled.
- **P4-02 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Run fixed local classifiers in a Linux worker with a system call allowlist, empty environment and no socket or file access after initialization.
- **P4-02 (ci)** [Rule validation tests](scripts/test_validation.py) · Run fixed local classifiers in a Linux worker with a system call allowlist, empty environment and no socket or file access after initialization.
- **P4-02 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Run fixed local classifiers in a Linux worker with a system call allowlist, empty environment and no socket or file access after initialization.
- **P4-03 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Preserve distinct author and reviewer identities, service scope, assumptions, objections and missing votes.
- **P4-03 (ci)** [Rule validation tests](scripts/test_validation.py) · Preserve distinct author and reviewer identities, service scope, assumptions, objections and missing votes.
- **P4-03 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Preserve distinct author and reviewer identities, service scope, assumptions, objections and missing votes.
- **P4-04 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Project the approved assessment to eight binary features. No strings, headers, payloads or credentials reach inference.
- **P4-04 (ci)** [Rule validation tests](scripts/test_validation.py) · Project the approved assessment to eight binary features. No strings, headers, payloads or credentials reach inference.
- **P4-04 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Project the approved assessment to eight binary features. No strings, headers, payloads or credentials reach inference.
- **P4-05 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Require one literal route, the current policy and a restricted allowlist. Broader or invalid proposals cannot pass.
- **P4-05 (ci)** [Offline comparison tests](scripts/test_simulation.py) and [route checks](scripts/test_rollout.py).
- **P4-05 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Require one literal route, the current policy and a restricted allowlist. Broader or invalid proposals cannot pass.
- **P4-06 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Check seven method contracts plus HTTPS sign-in, upload and JSON echo fixtures. Reject a HEAD regression.
- **P4-06 (ci)** [Offline comparison tests](scripts/test_simulation.py) and [route checks](scripts/test_rollout.py).
- **P4-06 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Check seven method contracts plus HTTPS sign-in, upload and JSON echo fixtures. Reject a HEAD regression.
- **P4-07 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Measure CPU and Python allocations for 1,024 decisions. Quarantine a candidate when either limit is exceeded.
- **P4-07 (ci)** [Rule validation tests](scripts/test_validation.py) · Measure CPU and Python allocations for 1,024 decisions. Quarantine a candidate when either limit is exceeded.
- **P4-07 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Measure CPU and Python allocations for 1,024 decisions. Quarantine a candidate when either limit is exceeded.
- **P4-08 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Verify a separately signed monitor bundle with issuer, expiry, revision, scope and digest checks.
- **P4-08 (ci)** [Rule validation tests](scripts/test_validation.py) · Verify a separately signed monitor bundle with issuer, expiry, revision, scope and digest checks.
- **P4-08 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Verify a separately signed monitor bundle with issuer, expiry, revision, scope and digest checks.
- **P4-09 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Recover using an independent root, increasing trust epoch, revoked keys and a ledger outside application backups.
- **P4-09 (ci)** [Rule validation tests](scripts/test_validation.py) · Recover using an independent root, increasing trust epoch, revoked keys and a ledger outside application backups.
- **P4-09 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Recover using an independent root, increasing trust epoch, revoked keys and a ledger outside application backups.
- **P4-10 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Compare proposed and current outcomes by route without forwarding history. Preserve unknowns and separate changed decisions.
- **P4-10 (ci)** [Offline comparison tests](scripts/test_simulation.py) and [route checks](scripts/test_rollout.py).
- **P4-10 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Compare proposed and current outcomes by route without forwarding history. Preserve unknowns and separate changed decisions.
- **P4-11 (development)** [Validation and publication](docs/TRIAL.md#rule-review) · Run five optional roles on synthetic evidence, retain the sources and objections, then repeat with the providers disabled.
- **P4-11 (ci)** [Rule validation tests](scripts/test_validation.py) · Run five optional roles on synthetic evidence, retain the sources and objections, then repeat with the providers disabled.
- **P4-11 (lab)** [Isolated Linux exercise](docs/TRIAL.md#acceptance-record) · Run five optional roles on synthetic evidence, retain the sources and objections, then repeat with the providers disabled.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="p5"></a>

## P5 · Enforcement and recovery

Move from observation to a narrowly approved block with a reliable way back.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P5-01 | Monitor mode | Record what would have matched without denying a request. Show counts and observation windows by service and revision. | 100% / 100% / 0% / 0% |
| P5-02 | Promotion approval | Display a policy diff and test results. Bind approval to the exact service, rule digest and time window. | 100% / 100% / 0% / 0% |
| P5-03 | Staged rollout | Enforce for the selected lab service while a synthetic control stays in monitor mode. Reject scope expansion without a new approval. | 100% / 100% / 0% / 0% |
| P5-04 | Health checks | Compare request spikes, traffic drops, errors, latency and synthetic health checks against a baseline. Mark insufficient data explicitly. | 100% / 100% / 0% / 0% |
| P5-05 | Rollback | Trigger a controlled regression and restore the last authorized behavior within the recovery budget. Preserve revocations and audit the reason. Quarantine the failed revision. | 100% / 100% / 0% / 0% |
| P5-06 | Emergency controls | Disable a single rule locally during a management outage without turning off unrelated protections. | 100% / 100% / 0% / 0% |
| P5-07 | Exception expiry | Require an owner and end time for exceptions. Restore the previous behavior on expiry and log the change. | 100% / 100% / 0% / 0% |
| P5-08 | Patch follow-up | Verify every affected instance against fresh post-update inventory and any required restart. Retest the service and review residual exposure before retiring a rule. Keep investigations open independently. | 100% / 100% / 0% / 0% |
| P5-09 | Emergency lockdown | Activate a preapproved, time-limited profile for verified administrators, sources or VPN access. Preview impact, preserve recovery access and test local cancellation and automatic expiry through a restart. | 100% / 100% / 0% / 0% |
| P5-10 | Continuous protection verification | Check each declared path and applied digest on a schedule and after changes. Use harmless test requests. Detect routing changes, lost inspection and stale checks. Alert and recompute coverage on recovery. | 100% / 100% / 0% / 0% |
| P5-11 | Emergency traffic pause | Stop forwarding for one HTTPS service or pause traffic by observed source, method and route, or matched rule. Require local administrator review, support timed release and optional scoped repeat triggers, and verify enforcement across workers and restart. | 100% / 100% / 0% / 0% |

**Exit criterion** · Demonstrate a false positive, recover locally during a controller outage, expire a temporary restriction and reconstruct each decision from the audit history.

### Evidence for P5

- **P5-01 (development)** [Local recovery](docs/TRIAL.md#local-control) · Count observed and matching methods by service, digest, revision and time window.
- **P5-01 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Count observed and matching methods by service, digest, revision and time window.
- **P5-01 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Count observed and matching methods by service, digest, revision and time window.
- **P5-02 (development)** [Local recovery](docs/TRIAL.md#local-control) · Require exact approval of the test summary, rule diff, scope, observed window and end time.
- **P5-02 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Require exact approval of the test summary, rule diff, scope, observed window and end time.
- **P5-02 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Require exact approval of the test summary, rule diff, scope, observed window and end time.
- **P5-03 (development)** [Local recovery](docs/TRIAL.md#local-control) · Apply one signed method trial to a selected loopback gateway while leaving a second service in monitor mode.
- **P5-03 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Apply one signed method trial to a selected loopback gateway while leaving a second service in monitor mode.
- **P5-03 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Apply one signed method trial to a selected loopback gateway while leaving a second service in monitor mode.
- **P5-04 (development)** [Local recovery](docs/TRIAL.md#local-control) · Detect spikes, drops, elevated errors, p95 increases, failed probes and inadequate windows.
- **P5-04 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Detect spikes, drops, elevated errors, p95 increases, failed probes and inadequate windows.
- **P5-04 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Detect spikes, drops, elevated errors, p95 increases, failed probes and inadequate windows.
- **P5-05 (development)** [Local recovery](docs/TRIAL.md#local-control) · Restore the signed trial’s monitor baseline and quarantine the failed candidate in an independent ledger.
- **P5-05 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Restore the signed trial’s monitor baseline and quarantine the failed candidate in an independent ledger.
- **P5-05 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Restore the signed trial’s monitor baseline and quarantine the failed candidate in an independent ledger.
- **P5-06 (development)** [Local recovery](docs/TRIAL.md#local-control) · Disable just the selected trial locally while preserving the separate access restriction.
- **P5-06 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Disable just the selected trial locally while preserving the separate access restriction.
- **P5-06 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Disable just the selected trial locally while preserving the separate access restriction.
- **P5-07 (development)** [Local recovery](docs/TRIAL.md#local-control) · Attach an owner and deadline to a scoped exception, then restore behavior and record expiry.
- **P5-07 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Attach an owner and deadline to a scoped exception, then restore behavior and record expiry.
- **P5-07 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Attach an owner and deadline to a scoped exception, then restore behavior and record expiry.
- **P5-08 (development)** [Local recovery](docs/TRIAL.md#local-control) · Require all original components, new approved inventory, required restarts, a successful retest and explicit residual review.
- **P5-08 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Require all original components, new approved inventory, required restarts, a successful retest and explicit residual review.
- **P5-08 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Require all original components, new approved inventory, required restarts, a successful retest and explicit residual review.
- **P5-09 (development)** [Local recovery](docs/TRIAL.md#local-control) · Preview and approve a short direct-source restriction, persist its deadline and support cancellation and expiry across a local restart.
- **P5-09 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Preview and approve a short direct-source restriction, persist its deadline and support cancellation and expiry across a local restart.
- **P5-09 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Preview and approve a short direct-source restriction, persist its deadline and support cancellation and expiry across a local restart.
- **P5-10 (development)** [Local recovery](docs/TRIAL.md#local-control) · Recheck declared paths on changes and five-minute intervals. Detect an incorrect digest and expire old observations after ten minutes.
- **P5-10 (ci)** [Scoped gateway checks](scripts/test_rollout.py) · Recheck declared paths on changes and five-minute intervals. Detect an incorrect digest and expire old observations after ten minutes.
- **P5-10 (lab)** [TLS acceptance](docs/TRIAL.md#acceptance-record) · Recheck declared paths on changes and five-minute intervals. Detect an incorrect digest and expire old observations after ten minutes.
- **P5-11 (development)** [Inbound controls](pr0tect/traffic.py) and [operator app](pr0tect/response.py).
- **P5-11 (ci)** [Automated response tests](scripts/test_traffic.py) cover confirmation, scope, expiry, audit errors, restart and shared decisions.
- **P5-11 (lab)** [Local HTTPS acceptance](docs/TRAFFIC.md#lab-verification) used synthetic traffic with one and two workers and a desktop and mobile browser layout.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="p6"></a>

## P6 · Pilot operations and release review

Prove the gateway can be operated, observed and removed in an isolated environment.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| P6-01 | Event privacy | Verify in-memory inspection, redacted event fields, log rotation and retention limits using synthetic sensitive values. | 100% / 100% / 0% / 0% |
| P6-02 | Operator reporting | Export a service-level timeline linking advisory, tests, decision, rule revision, rollback and unresolved coverage. | 100% / 100% / 0% / 0% |
| P6-03 | Notifications | Deduplicate repeated events, deliver a recovery notice and test bounded retries when the destination is offline. | 100% / 100% / 0% / 0% |
| P6-04 | Outage handling | Test controller, feed, model, disk and upstream failures. Document the observed client response for each failure mode. | 100% / 100% / 0% / 0% |
| P6-05 | Capacity testing | Measure throughput, concurrency, CPU, memory and p50, p95 and p99 latency with inspection on and off. Publish the hardware, workload, recovery timings and results against the pilot budgets. | 100% / 50% / 0% / 0% (blocked) |
| P6-06 | Install and upgrade | Repeat a clean install, in-place upgrade and reversal on a supported Linux VM. Publish exact prerequisites. | 100% / 100% / 0% / 0% |
| P6-07 | Backup and restore | Restore configuration, trust material and policies on a fresh isolated host. Verify that stale policies stay inactive. | 100% / 100% / 0% / 0% |
| P6-08 | Release review | Publish a dependency inventory, signed build checks, independent review findings, support limits and unresolved release blockers. | 75% / 50% / 0% / 0% (blocked) |
| P6-09 | Incident response mode | Open one scoped case, preserve authorized redacted evidence with integrity hashes and build a UTC timeline. Verify ownership, export, retention and independent investigation closure. | 100% / 100% / 0% / 0% |
| P6-10 | Configuration drift | Compare the approved configuration with active routes, trust, certificate identities and policy digests. Detect a lab mismatch, suppress duplicate alerts and verify reconciliation without silent overwrites. | 100% / 100% / 0% / 0% |
| P6-11 | Automated backup verification | Schedule isolated restores of encrypted backups. Detect corruption, obsolete keys and stale policies. Record backup age, last successful restore, recovery time and alerts on failure. | 100% / 100% / 0% / 0% |
| P6-12 | MSP integration contracts | Test tenant-scoped pairing, inventory import, incident updates, expiring firewall requests and health events against local test doubles. Reject duplicates, revoked permissions and mismatched tenants. Repeat with integrations disabled. | 100% / 100% / 0% / 0% |
| P6-13 | Passive honeypot | Keep the HTTPS decoy off by default and isolated from real services. Verify redacted evidence collection, safe shutdown, separate reporting consent and listener isolation under load. | 100% / 100% / 0% / 0% |
| P6-14 | VM sizing wizard | Plan workloads from active users or measured traffic. Compare CPU, RAM, open TLS connections, bandwidth and external log retention. Flag process limits and unverified scaling. Export an offline plan without changing the gateway. | 100% / 100% / 0% / 0% |

**Exit criterion** · Publish reproducible lab results, supported configurations, open risks and recovery instructions before offering a pilot build.

### Evidence for P6

- **P6-01 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · In-memory HTTP metadata, per-service rotation, decoy retention and explicit loss counters.
- **P6-01 (ci)** [Operations tests](scripts/test_operations.py) and [decoy tests](scripts/test_honeypot.py).
- **P6-01 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · The isolated service accepted 32 decoy requests without retaining synthetic secrets. Extra records exercised the 1,000-request ceiling.
- **P6-02 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · Export a scoped, authenticated timeline linking source reviews, workflow tests, revisions, rollback and unresolved listeners.
- **P6-02 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-02 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · A retained service history linked the rolled-back trial with its original authenticated assessment.
- **P6-03 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · Deduplicate notifications, emit recovery, retry twice with delay and count discarded notices.
- **P6-03 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-03 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · Repeated drift generated one finding. Four notices covered backup and route failures and recovery.
- **P6-04 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · Exercise disconnected operation, failed reads, unavailable models, a failed SQLite writer and upstream loss.
- **P6-04 (ci)** [Operations tests](scripts/test_operations.py) and [recovery checks](scripts/test_rollout.py).
- **P6-04 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · [Client results](docs/OPERATIONS.md#failure-behavior) include 200, 403 and 502 responses and two recorded write losses.
- **P6-05 (development)** The [capacity driver](scripts/capacity_lab.py) and [paired results](docs/CAPACITY.md) cover 200 concurrent TLS sessions, latency by workload, resource use and response integrity. All 93,600 measured responses matched. [Capacity capture](scripts/target_capacity.py) now handles short and full pairs. Separate-host evidence remains required. [Three-guest capture](docs/CAPACITY.md#three-guest-capacity-runner) separates traffic and control connections and compares both sides against resource limits.
- **P6-05 (ci)** [Session tests](scripts/test_sessions.py) cover client separation, limits, promotion and audit recovery. [Report tests](scripts/test_capacity_report.py) check completeness, pairing and thresholds.
- **P6-05 (blocked)** [Five of six pairs exceeded a latency limit](docs/CAPACITY.md#paired-differences). Dedicated 15-minute trials and recovery under load remain open.
- **P6-06 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Private packaging checks](scripts/package_cycle.py) cover an old build, upgrade, offline reversal, workspace canary and return to the new build.
- **P6-06 (ci)** [Package verification](scripts/check_demo_install.py) also rejects modified bytes.
- **P6-06 (lab)** [Ubuntu VM](https://github.com/agit8or1/pr0tect/actions/runs/49173524334/job/151269632660) and Debian 13 passed fresh setup, upgrade, offline reversal and reactivation.
- **P6-07 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Encrypted configuration recovery](pr0tect/recovery.py) writes a new inactive database with current independently supplied trust.
- **P6-07 (ci)** [Operations tests](scripts/test_operations.py) cover corrupt, obsolete and expired material.
- **P6-07 (lab)** [Fresh VM](https://github.com/agit8or1/pr0tect/actions/runs/49173524334/job/151270419747) verified the replacement issuer, inert policy, no listeners and no delivery.
- **P6-08 (development)** [Candidate inventory and detached verification](docs/RELEASE_REVIEW.md) bind the private test build to independent findings. No independent assessment has been received. [Offline signing](scripts/sign_review.py) separates publisher and reviewer credentials. [Managed update policy](docs/RELEASE_REVIEW.md#signed-web-updates) checks both signatures and revocations for upgrades and rollback when configured.
- **P6-08 (ci)** [Evidence tests](scripts/test_release_review.py) reject reused keys, changed findings, untrusted issuers and the wrong candidate.
- **P6-08 (blocked)** [Independent release review and durable release trust remain pending](docs/OPERATIONS.md#build-review).
- **P6-09 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Local cases](pr0tect/operations.py) bind redacted evidence, source hashes, owner, UTC actions, independent disposition and retention.
- **P6-09 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-09 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · The 32-entry incident survived rollback and expired separately.
- **P6-10 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · Compare declared routes, current trust, certificate identity and policy digest without applying changes.
- **P6-10 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-10 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · The drift exercise observed a changed digest, suppressed duplicates and emitted one recovery.
- **P6-11 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Scheduled restore verification](pr0tect/recovery.py) checks daily and on version changes. Record age, last success, recovery time and failures.
- **P6-11 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-11 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · A damaged test envelope alerted. A new isolated database restored successfully. An aged copy remained inactive.
- **P6-12 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Disconnected capability contracts](pr0tect/contracts.py) cover scoped pairing, incident updates, expiring restrictions, inventory and health.
- **P6-12 (ci)** [Operations tests](scripts/test_operations.py)
- **P6-12 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · Four local contracts passed. Wrong scope, replay and disabled integration were rejected.
- **P6-13 (development)** [Operations evidence](docs/OPERATIONS.md#service-operations) · [Passive decoy](pr0tect/honeypot.py) starts separately and has independent, expiring private and community consents.
- **P6-13 (ci)** [Decoy tests](scripts/test_honeypot.py) and [Operations tests](scripts/test_operations.py).
- **P6-13 (lab)** [Isolated lab exercise](scripts/operations_lab.py) · 32 synthetic requests across eight concurrent batches returned empty 404s alongside 16 correct gateway outcomes. Both reporting previews were cancelled.
- **P6-14 (development)** [Sizing wizard](docs/SIZING.md) covers compact, standard, 40+ vCPU and custom scenarios. [Calculator](pr0tect/ui/sizing.js) and [resource limits](pr0tect/sizing.py) require no new dependencies.
- **P6-14 (ci)** [Python quota checks](scripts/test_sizing.py), [model checks](scripts/test_dashboard_ui.js) and [Chrome interaction checks](scripts/check_dashboard_chrome.py).
- **P6-14 (lab)** [UI exercise](docs/SIZING.md#wizard-verification) verified both themes, seven widths, offline JSON and print output. Actual multi-process performance remains unverified.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f1"></a>

## F1 · Remote access and authentication

Extend the policy model to remote access after the web pilot.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F1-01 | SSH | Validate source restrictions, connection limits and authentication event correlation without collecting credentials. | 100% / 100% / 0% / 0% |
| F1-02 | RDP | Test native client compatibility, source policies and session metadata. Show when the gateway cannot see authentication outcomes. | 100% / 100% / 0% / 0% |
| F1-03 | RD Gateway | Validate HTTPS transport, long-lived sessions and optional UDP paths separately. Mark unverified paths as uncovered. | 75% / 50% / 0% / 0% |
| F1-04 | Authentication signals | Correlate trusted failure events, detect repeated failures and apply time-limited restrictions with shared-IP safeguards. | 100% / 100% / 0% / 0% |
| F1-05 | Identity integration | Verify MFA at supported identity boundaries. Preview restricted access, test timed recovery and identify unsupported clients. | 100% / 100% / 0% / 0% |

**Exit criterion** · Publish separate compatibility and visibility results for each supported client and transport.

### Evidence for F1

- **F1-01 (development)** [SSH monitor](pr0tect/ssh_monitor.py) correlates an active stream with one trusted server outcome.
- **F1-01 (ci)** [Session checks](scripts/test_ssh_monitor.py) reject swapped, expired and reused references.
- **F1-01 (lab)** [Native OpenSSH exercise](docs/SSH.md#linux-acceptance) verified source and capacity limits and a public-key authentication event.
- **F1-02 (development)** [Desktop lab](docs/APPLICATION_LABS.md#rdp) pairs a native client and relay with a private display.
- **F1-02 (ci)** [Session test](scripts/test_00_native.py) reports unknown authentication even for an admitted connection.
- **F1-02 (lab)** [FreeRDP](https://github.com/agit8or1/pr0tect/actions/runs/49367631462) verified source refusal, two display colors and disconnect.
- **F1-03 (development)** [Transport rehearsal](docs/TRANSPORT.md#rd-gateway-transport-rehearsal) separates stream continuity from optional datagrams. Native paths remain uncovered. [Managed relay](pr0tect/live.py) supports one-way continuity and the [private UDP companion](pr0tect/rd_datagram.py). A local TLS rehearsal lasted 310.78 seconds and reconnected. [Live transport observations](docs/MANAGED_ROADMAP.md#observe-client-traffic) separate TCP duration and paired UDP datagrams in each direction.
- **F1-03 (ci)** [Loopback checks](scripts/test_rd_gateway.py) cover capacity, reconnect, datagram expiry, disabled UDP and failure reporting.
- **F1-04 (development)** [Signed failure correlation](pr0tect/identity_gate.py) uses one-use challenges and subject-scoped timers.
- **F1-04 (ci)** [Identity tests](scripts/test_identity_gate.py) reject replay and mismatched scope and check expiry.
- **F1-04 (lab)** [TCP relay](docs/IDENTITY_GATE.md#linux-acceptance) preserved access for a second identity on the same address.
- **F1-05 (development)** [Signed MFA boundary](pr0tect/identity_gate.py) previews restrictions and rejects unsupported clients.
- **F1-05 (ci)** [Local MFA tests](scripts/test_identity_gate.py) require both factors and reject reused codes.
- **F1-05 (lab)** [Nine connections](docs/IDENTITY_GATE.md#linux-acceptance) with a synthetic provider, a single-factor denial and timed recovery.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f2"></a>

## F2 · Mail, DNS and voice

Introduce one protocol parser at a time with its own compatibility tests.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F2-01 | SMTP | Test relay compatibility, command sequencing, STARTTLS transitions and mail queue health without storing message bodies. | 100% / 100% / 0% / 0% |
| F2-02 | IMAP and POP3 | Measure login and synchronization behavior over supported TLS modes. Document where only connection metadata is visible. | 100% / 100% / 0% / 0% |
| F2-03 | DNS | Check request format, response handling and policy exceptions across UDP and TCP. Verify large valid responses. | 100% / 100% / 0% / 0% |
| F2-04 | SIP | Validate registration and call signaling with a lab PBX. Keep media payloads out of inspection logs. | 100% / 100% / 0% / 0% |

**Exit criterion** · Each published profile states exactly what it parses before and after encryption.

### Evidence for F2

- **F2-01 (development)** [SMTP fixture](pr0tect/mail_lab.py) checks sequencing, TLS upgrade and a bounded queue.
- **F2-01 (ci)** [Mail tests](scripts/test_mail_lab.py) include an unrelated issuer and saturation.
- **F2-01 (lab)** [SMTP relay](docs/MAIL.md#linux-acceptance) rejected four out-of-order commands and accepted a synthetic message after STARTTLS.
- **F2-02 (development)** [Mailbox fixture](pr0tect/mail_lab.py) measures login and metadata sync over implicit TLS.
- **F2-02 (ci)** [Standard library clients](scripts/test_mail_lab.py) verify a message count and identifiers.
- **F2-02 (lab)** [IMAP and POP3](docs/MAIL.md#linux-acceptance) each synchronized one synthetic entry over TLS.
- **F2-03 (development)** [Loopback DNS monitor](pr0tect/dns_lab.py) for exact .test name and type exceptions.
- **F2-03 (ci)** [DNS tests](scripts/test_dns_lab.py) cover wire format, matching, timeout and policy failures.
- **F2-03 (lab)** [Linux acceptance](docs/DNS.md#linux-acceptance) · 13 UDP and TCP exchanges including a complete 8,124-byte TCP retry.
- **F2-04 (development)** [Local SIP switch](scripts/sip_lab.py) routes one call between two registered extensions through the UDP relay.
- **F2-04 (ci)** [SIP tests](scripts/test_sip_lab.py) reject incorrect peers, destinations, lengths and call order and check body exclusion.
- **F2-04 (lab)** [Native client exercise](docs/TRANSPORT.md#sip-signaling) completed four registration pairs and calls on loopback.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f3"></a>

## F3 · Other network services

Offer a clearly labeled network policy when a service has no application parser.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F3-01 | TCP and UDP | Test allowed peers, session limits, idle expiry and behavior after a gateway restart for both transports. | 100% / 100% / 0% / 0% |
| F3-02 | VPN and encrypted tunnels | Evaluate WireGuard, IPsec and OpenVPN compatibility. Report outer connection controls separately from tunnel contents. | 100% / 100% / 0% / 0% |
| F3-03 | Database and file services | Evaluate restrictions for database, SFTP and SMB listeners on private networks. Document protocol-specific gaps. | 100% / 100% / 0% / 0% |
| F3-04 | Infrastructure and IoT | Evaluate LDAP, SNMP and MQTT individually. Publish a tested visibility matrix before advertising any deep inspection. | 100% / 100% / 0% / 0% |

**Exit criterion** · A coverage report distinguishes connection controls from verified application inspection.

### Evidence for F3

- **F3-01 (development)** [Loopback relays](pr0tect/relay.py) restrict peers, bound sessions and remove idle connections and associations.
- **F3-01 (ci)** [Socket tests](scripts/test_relay.py) cover denial, capacity, idle expiry, restart and invalid settings.
- **F3-01 (lab)** [Linux transport exercise](docs/TRANSPORT.md#verification) verified TCP and UDP listener restart with empty session state.
- **F3-02 (development)** [VPN scope](docs/TRANSPORT.md#vpn-transport-scope) separates outer source decisions from endpoint verification and unsupported paths.
- **F3-02 (ci)** [Isolated tests](scripts/test_00_native.py) exercise OpenVPN, WireGuard and the established IPsec UDP data path independently.
- **F3-02 (lab)** [VPN compatibility results](docs/TRANSPORT.md#vpn-compatibility-results) record mutual TLS, a userspace tunnel and authenticated ESP-in-UDP. No IKE or native ESP support is claimed.
- **F3-03 (development)** [Private listener lab](scripts/private_services_lab.py) applies source and connection policies to Redis, SFTP and SMB.
- **F3-03 (ci)** [Relay tests](scripts/test_relay.py) cover denial, limits, restart and expiry. The private listener script checks native clients.
- **F3-03 (lab)** [Three Linux runs](docs/TRANSPORT.md#private-service-listeners) checked a database ping, read-only SFTP listing and synthetic SMB share.
- **F3-04 (development)** [Infrastructure fixtures](pr0tect/infrastructure_lab.py) run separate LDAP, SNMP and MQTT exchanges.
- **F3-04 (ci)** [Wire tests](scripts/test_infrastructure_lab.py) check explicit admission, lengths and identifiers.
- **F3-04 (lab)** [Visibility matrix](docs/TRANSPORT.md#infrastructure-visibility-matrix) documents transport metadata only.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f4"></a>

## F4 · MSP management and integrations

Coordinate protection across sites with explicit tenant boundaries.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F4-01 | Tenant isolation | Extend P1-07 across multiple sites. Test delegated technicians, service accounts, queued actions, secrets, exports and audits with two independently managed customers. | 100% / 100% / 0% / 0% |
| F4-02 | Policy templates | Preview inherited settings, customer overrides and proposed changes before a staged fleet rollout. | 100% / 100% / 0% / 0% |
| F4-03 | Agit8or Connect | Verify pairing, limited permissions, signed events, replay rejection and revocation before enabling any connector. | 100% / 100% / 0% / 0% |
| F4-04 | Clientst0r | Map an event to Customer 360, open one incident per condition and update the ticket on recovery. | 100% / 100% / 0% / 0% |
| F4-05 | Rem0te | Import dated inventory and patch evidence. Treat stale data as unknown. Verify any patch deployment request has its own approval and check post-restart state before retirement. | 100% / 100% / 0% / 0% |
| F4-06 | OPNManager | Preview IP reputation and geographic restrictions plus approved, expiring firewall actions. Test rejection, expiry and rollback separately on OPNsense and pfSense where supported. | 75% / 50% / 0% / 0% |
| F4-07 | m0nitor | Link gateway health changes to network observations without sharing raw request contents. | 100% / 100% / 0% / 0% |
| F4-08 | Client reporting | Export a per-customer summary of exposed services, coverage gaps, temporary rules and outstanding updates. | 100% / 100% / 0% / 0% |

**Exit criterion** · A two-customer test proves that actions, secrets, exports and alerts cannot cross customer boundaries.

### Evidence for F4

- **F4-01 (development)** [Site review broker](pr0tect/site_access.py) scopes grants, jobs and exports by workspace and site.
- **F4-01 (ci)** [Isolation tests](scripts/test_site_access.py) cover collisions, revocation, audit scope and secret redaction.
- **F4-01 (lab)** [Two customers and four sites](docs/CUSTOMERS.md#two-customer-acceptance) completed separate review jobs.
- **F4-02 (development)** [Template preview](pr0tect/templates.py) compares inherited settings and overrides across ordered service groups.
- **F4-02 (ci)** [Preview tests](scripts/test_customer.py) cover precedence, invalid layers, stale revisions and no writes.
- **F4-02 (lab)** [Two groups](docs/CUSTOMERS.md#lab-verification) retained both operating policies and showed the winning layer for each setting.
- **F4-03 (development)** [SDK bridge](pr0tect/paired.py) requires an active event-only pairing for the selected workspace and service.
- **F4-03 (ci)** [Grant tests](scripts/test_connect.py) cover cross-tenant scope, manual bypass, revocation and replay.
- **F4-03 (lab)** [Reference SDK](docs/CONNECT.md#sdk-pairing) verified an invitation, approved scopes, token exchange and signed event lifecycle in memory.
- **F4-04 (development)** [Local PSA adapter](scripts/adapters/clientst0r.py) writes internal incident notes and receipts to a disposable Clientst0r database.
- **F4-04 (ci)** [Plan tests](scripts/test_connect.py) cover duplicate raises, rollback, recovery and reopening.
- **F4-04 (lab)** [Native PSA lab](docs/CONNECT.md#native-psa-lab) verified ticket ownership, recovery, reopening, rollback and duplicate handling.
- **F4-05 (development)** [Signed offline export](scripts/adapters/rem0te.mjs) binds a separate approval to the target and patch scan.
- **F4-05 (ci)** [Synthetic review](scripts/test_rem0te.py) rejects stale scans, mismatched signatures and missing restart evidence before retirement.
- **F4-05 (lab)** [Rem0te state functions](docs/REM0TE.md#native-state-verification) produced signed evidence for five Windows patch outcomes.
- **F4-06 (development)** [Offline firewall previews](docs/FIREWALL_PREVIEW.md) simulate per-service decisions. Both appliance checks remain open. [Timed restrictions](pr0tect/restrictions.py) apply to managed listeners. The separate [appliance lease helper](scripts/appliance_lease.sh) needs field validation. [Interrupted lease recovery](docs/MANAGED_ROADMAP.md#interrupted-appliance-leases) checks ownership and requires explicit console approval.
- **F4-06 (ci)** [Simulation tests](scripts/test_firewall.py) cover both target labels, rejection, expiry, rollback, changed policies and tampering.
- **F4-07 (development)** [Network report](pr0tect/network_report.py) correlates offline m0nitor observations and local transitions.
- **F4-07 (ci)** [Export tests](scripts/test_network_report.py) and [transition tests](scripts/test_health_watch.py) check freshness and scope.
- **F4-07 (lab)** [Native m0nitor functions](docs/NETWORK_REPORT.md#linux-acceptance) generated synthetic rows for four transitions.
- **F4-08 (development)** [Client report](pr0tect/client_report.py) produces scoped HTML and JSON summaries of exposure, updates, certificate review and temporary controls.
- **F4-08 (ci)** [Workspace tests](scripts/test_customer.py) check permissions, redaction, stale data, expiration and tampered control records.
- **F4-08 (lab)** [Two customers](docs/CUSTOMERS.md#lab-verification) shared a service ID with distinct findings. Both exports and the printed layout were checked locally.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f5"></a>

## F5 · Deployment and availability

Expand deployment choices after the pilot has a repeatable recovery procedure.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F5-01 | Virtual appliances | Validate fresh provisioning and restore on Proxmox, Hyper-V and VMware independently. | 75% / 50% / 0% / 0% |
| F5-02 | Container deployment | Publish a least-privilege configuration for supported proxy modes and document networking limits. | 100% / 100% / 0% / 0% |
| F5-03 | High availability | Test failover, network partitions, policy consistency and service restoration across a redundant pair. | 100% / 100% / 0% / 0% |
| F5-04 | Disconnected operation | Import signed updates offline, handle key rotation and warn about stale feeds without requiring cloud registration. | 100% / 100% / 0% / 0% |
| F5-05 | Multi-process VM capacity | Test traffic distribution across isolated gateway processes on a 40+ vCPU VM. Compare scaling, latency, memory, audit durability and policy consistency during worker loss and recovery. | 100% / 50% / 0% / 0% |

**Exit criterion** · Document supported topologies and recovery times for each tested platform.

### Evidence for F5

- **F5-01 (development)** [Two-guest rehearsal](docs/TEST_INSTALL.md#two-guest-recovery-rehearsal) checks the guest family, fresh demo installation and inactive restore. Native provisioning remains unverified. [Guest configuration](scripts/appliance_config.py) and [encrypted inactive transfer](pr0tect/migration.py) support deployment on a fresh Ubuntu guest. [Headless media and guest checks](docs/APPLIANCE.md) cover pinned first boot, reboot and inactive restoration.
- **F5-01 (ci)** [Guest transfer tests](scripts/test_vm_lab.py) exercise synthetic recovery and reject container, same-guest, build, platform and digest mismatches.
- **F5-02 (development)** [Container configuration](docs/CONTAINER.md#persistent-monitor) covers the disposable and persistent synthetic HTTPS monitors with no external network. Public ingress and production service deployment remain outside this lab.
- **F5-02 (ci)** [Packaging tests](scripts/test_container.py) verify the build, volume limits, restart and cleanup. [Local tests](scripts/test_persistent_lab.py) verify authentication, policy checks, the resident listener and clean shutdown.
- **F5-02 (lab)** [Hosted Linux restart](docs/CONTAINER.md#hosted-verification) verified the same identity, policy, service profile and audit history across two isolated containers.
- **F5-03 (development)** [Monitor pair](pr0tect/availability.py) checks policy and HTTPS reachability before routing new connections.
- **F5-03 (ci)** [Failover tests](scripts/test_availability.py) exercise node loss, partitions, trust and policy consistency.
- **F5-03 (lab)** [Two local gateways](docs/AVAILABILITY.md#linux-acceptance) isolated both paths, restored service and verified audit decisions.
- **F5-04 (development)** [Offline verifier](pr0tect/offline.py) checks signed KEV, OSV and EPSS files against a pinned delegation, expiry and increasing sequence.
- **F5-04 (ci)** [Disconnected checks](scripts/test_offline.py) cover key rotation, approval, blocked downgrades, expiry and interrupted writes.
- **F5-04 (lab)** [Offline exercise](docs/OFFLINE.md#lab-verification) verified a disconnected trial suspended at expiry and checked the desktop and phone review.
- **F5-05 (development)** [Linux monitor pool](docs/WORKERS.md) · [Supervisor](pr0tect/pool.py) · [TLS worker](pr0tect/worker.py) · [Measured distribution across 1–40 workers](docs/WORKERS.md#shared-host-measurements). [Worker recovery with 400 sessions](docs/WORKERS.md#recovery-exercise). The 40+ vCPU target check is open. [Target capture](scripts/target_capacity.py) collects scaling, recovery and policy checks on eligible VMs. [December 15 recovery results](docs/TEST_READINESS.md#local-engineering-results) cover process loss on nine CPUs.
- **F5-05 (ci)** [Worker tests](scripts/test_pool.py) cover both TLS protocols, recovery, shared rate limits, certificate rotation, admission, interrupted sessions and audit failure.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f6"></a>

## F6 · Optional intelligence exchange

Share useful signals without depending on a central service.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F6-01 | Opt-in sharing | Show operators the exact outgoing fields before enabling a destination. Verify that identifying fields are excluded. | 100% / 100% / 0% / 0% |
| F6-02 | Abuse resistance | Quarantine duplicate, conflicting or untrusted submissions. Require independent corroboration and local tests. | 100% / 100% / 0% / 0% |
| F6-03 | Distribution and recall | Extend P4-09 to shared updates. Recall a signed community artifact across installations and verify that local enforcement never accepts a recalled copy after reconnection. | 100% / 100% / 0% / 0% |
| F6-04 | Hosted AI providers | Allow explicit provider selection and enforce per-customer data limits, spending ceilings and a local fallback. | 100% / 100% / 0% / 0% |

**Exit criterion** · A clean install sends no telemetry. Revoking participation stops future sends and clears pending submissions.

### Evidence for F6

- **F6-01 (development)** [Independent reporting channels](docs/HONEYPOT.md#optional-reporting) require a separate preview, one-time approval and destination for each channel. Both default to off.
- **F6-01 (ci)** [Consent tests](scripts/test_honeypot.py) and [local HTTPS receipt](scripts/test_collector.py) verify separation, exact fields and expiry. No hosted deployment.
- **F6-01 (lab)** [Two HTTPS collectors](docs/HONEYPOT.md#independent-review-of-counts) received the exact approved bytes once per channel. Cancellation remained independent.
- **F6-02 (development)** [Review desk](pr0tect/corroboration.py) requires independent groups, a matching local sample and no dispute. Reports stay separate from enforcement.
- **F6-02 (ci)** [Exchange tests](scripts/test_exchange.py) cover conflicting votes, signatures, replay, evidence gaps, expiry and ambiguity.
- **F6-02 (lab)** [Second workspace](docs/HONEYPOT.md#independent-review-of-counts) verified a matching pattern and a later signed dispute.
- **F6-03 (development)** [Root-signed recalls](pr0tect/offline.py) exclude withdrawn advisory snapshots and [suspend dependent trials](pr0tect/rollout.py).
- **F6-03 (ci)** [Recall checks](scripts/test_offline.py) cover two independent gateways, replay, reformatting, re-signing and reopening a workspace.
- **F6-03 (lab)** [Two-site exercise](docs/OFFLINE.md#lab-verification) verified each site stopped enforcing after receiving the same signed notice and rejected the old trial on restart. [HTTPS recovery](docs/OFFLINE.md#optional-https-recall-checks) suspended an active trial after an outage.
- **F6-04 (development)** [Optional second opinions](pr0tect/advisory_ai.py) require a provider selection, fixed price, customer budgets and one-time approval.
- **F6-04 (ci)** [Provider checks](scripts/test_advisory_ai.py) cover separate budgets, limited input, no redirects and local fallback.
- **F6-04 (lab)** [HTTPS fixture](docs/AI_REVIEW.md#linux-acceptance) handled synthetic review requests without a paid account.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f7"></a>

## F7 · Application profiles

Extend the IIS pilot profile with separate, versioned workflow tests for each application.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F7-01 | WordPress | Test sign-in, editing, media uploads and REST operations. Record tested plugins and identify untested extensions. | 100% / 100% / 0% / 0% |
| F7-02 | Nextcloud | Test browser sign-in, WebDAV, chunked transfers, sharing and sync clients. Report inspection limits for large uploads. | 100% / 100% / 0% / 0% |
| F7-03 | Exchange | Verify supported webmail, Autodiscover and synchronization workflows per version. Keep SMTP and opaque transports outside the web coverage claim. | 50% / 50% / 0% / 0% |
| F7-04 | RD Gateway | After F1-03, verify supported clients, reconnection and long sessions. Report HTTPS and optional UDP separately. Explicitly mark desktop contents outside inspection scope. | 50% / 50% / 0% / 0% |

**Exit criterion** · Publish the tested versions, protocols, inspection limits, compatible workflows and rollback procedure for each profile.

### Evidence for F7

- **F7-01 (development)** [WordPress lab](docs/APPLICATION_LABS.md#wordpress) uses a local database and monitor.
- **F7-01 (ci)** [REST checks](scripts/wordpress/run.py) cover cookies, a nonce, draft edits and a file upload.
- **F7-01 (lab)** [Core test](https://github.com/agit8or1/pr0tect/actions/runs/49367631462) verified the zero-plugin installation behind the monitor.
- **F7-02 (development)** [Nextcloud fixture](docs/APPLICATION_LABS.md#nextcloud) verifies browser identity, WebDAV uploads, sharing and client sync.
- **F7-02 (ci)** [HTTPS transfer tests](scripts/test_webdav.py) check the inspection boundary, redaction and size limit. [Native fixture](scripts/nextcloud/run.py) checks assembled bytes, share revocation and two-way sync.
- **F7-02 (lab)** [Nextcloud 31.0.14](https://github.com/agit8or1/pr0tect/actions/runs/49380445814) confirmed Chromium login and both directions of native Linux synchronization.
- **F7-03 (development)** [Exchange web monitor](docs/APPLICATION_LABS.md#exchange-web-monitor) covers selected literal routes. Native mailbox and version checks remain open. [Version-labelled health checks](pr0tect/service_checks.py) report each origin component independently. [Live workflow counts](docs/MANAGED_ROADMAP.md#observe-client-traffic) distinguish OWA, Autodiscover and ActiveSync requests and responses by category.
- **F7-03 (ci)** [TLS monitor tests](scripts/test_exchange_web.py) cover synthetic requests, metadata, size limits and route gaps.
- **F7-04 (development)** [FreeRDP client fixture](scripts/desktop/run.py) exercises repeated frame changes, interruption and a fresh connection. Windows RD Gateway remains unverified. [Managed presets](docs/MANAGED_ROADMAP.md) distinguish TCP reachability, companion readiness and uncovered native client workflows. [Operator-labelled observations](docs/MANAGED_ROADMAP.md#observe-client-traffic) retain connection counts and duration without linking sessions to users.
- **F7-04 (ci)** [Native FreeRDP client test](https://github.com/agit8or1/pr0tect/actions/runs/49395192487) verified 12 changes over 61 seconds and a fresh client connection. No Microsoft RD Gateway or UDP claim.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)

<a name="f8"></a>

## F8 · Certificate management across services

Treat certificate ownership, renewal and trust as a shared capability across protocols.

| ID | Capability | Acceptance criterion | Dev / Test / Pilot / Prod |
| --- | --- | --- | --- |
| F8-01 | Cross-protocol inventory | Track public X.509 identity, purpose, owner service, protocol, port, expiry, prior fingerprint and issuer across a tenant. Surface unknown deployment and verification status. | 100% / 100% / 0% / 0% |
| F8-02 | External certificate lifecycle | Verify complete chains and key ownership, replace certificates without interruption and retain working identities after failure. Verify external renewal and rollback on the target service. | 100% / 100% / 0% / 0% |
| F8-03 | Protocol-specific deployment | Verify authorized certificate distribution, trust and client identity for each service type. Test mutual TLS, STARTTLS and pass-through separately. Never infer traffic visibility from an inventory record. | 100% / 100% / 0% / 0% |

**Exit criterion** · Each enabled service adapter demonstrates safe rotation and recovery on the target platform. Inventory-only assets are labeled separately.

### Evidence for F8

- **F8-01 (development)** [Cross-protocol inventory](docs/TLS_LAB.md#certificate-inventory) separates inventory records with unknown deployment and trust from the active HTTPS leaf and verified upstream.
- **F8-01 (ci)** [Inventory checks](scripts/test_external_tls.py) cover PEM and DER, two workspaces, five uses and the previous distinct fingerprint.
- **F8-01 (lab)** [Linux inventory exercise](docs/TLS_LAB.md#external-renewal-and-rollback) · Supplied public certificates remained distinct from verified listener identities.
- **F8-02 (development)** [Verified worker identities](pr0tect/tls_snapshot.py) · Validate the external chain and preserve one sealed revision for worker replacement.
- **F8-02 (ci)** [External TLS tests](scripts/test_external_tls.py) cover live renewal, trust changes, invalid chains, audit failure, expiry and rollback.
- **F8-02 (lab)** [Two-worker HTTPS exercise](docs/TLS_LAB.md#external-renewal-and-rollback) · Four established sessions survived replacement and operator rollback. A new worker recovered while the source key was inconsistent.
- **F8-03 (development)** [Disposable handoff](pr0tect/tls_delivery.py) binds a service revision, client, protocol and key fingerprints to one approval.
- **F8-03 (ci)** [Certificate checks](scripts/test_tls_delivery.py) reject substitution, replay, expiry and stale service revisions.
- **F8-03 (lab)** [Four local endpoints](docs/TLS_LAB.md#protocol-handoff) tested mutual TLS, SMTP STARTTLS and opaque TCP pass-through independently.

[Back to project scope](#project-scope) · [Product tracks](#product-tracks)
