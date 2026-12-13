# Proposed architecture

[Overview](../README.md) · [Service profiles](../FEATURES.md) · [Roadmap](../ROADMAP.md)

The first deployment will put one reverse proxy in front of a lab web service. An administrator should be able to disconnect the research and management components without stopping an already configured gateway. Implementation choices remain open.

## Component boundaries

Each component gets only the authority it needs. The live request path should have no dependency on a model API, remote reputation lookup or central controller.

| Component | Responsibility | Boundary |
| --- | --- | --- |
| Gateway | Terminate authorized TLS, select a service, evaluate a local policy and forward allowed traffic | Accept verified bundles for its assigned services only |
| Management service | Store inventory, permissions, approvals and policy history | Keep management access separate from public listeners |
| Feed workers | Retrieve versioned advisories on a schedule | Treat downloaded text as untrusted data and keep the previous valid snapshot |
| Optional model workers | Research advisories, draft and review rules, check compatibility and summarize approved findings | No signing credentials, direct deployment rights, customer traffic or administrative tools |
| Isolated validator | Compare policy decisions on synthetic fixtures and eligible metadata under resource limits | No access to customer networks or production credentials |
| Publisher | Bind the approved digest to a tenant, service, revision and validity window | Sign only reviewed artifacts using a separate key |
| Event store | Record decisions, health and evidence references | Retain minimal metadata under a configurable deletion schedule |
| History worker | Match a specific advisory revision to earlier service records and events | Read only the assigned tenant's permitted fields and record gaps |
| Verification worker | Compare intended and applied policy, check declared paths and detect drift | Use owner-approved test paths only, with no authority to change configuration |
| Connector workers | Exchange scoped inventory, ticket, health and approval records | Use independent revocable identities and bounded queues for each tenant and destination |

## Isolation from the first pilot

Derive the tenant from the authenticated session or pairing. Reject a missing or conflicting scope before reading records or scheduling work. Include tenant and service identifiers in storage keys, cache lookups, queued jobs, approvals, signed bundles, evidence and exports. Recheck the permission at execution time. A hostname alone cannot identify a service.

Run two synthetic tenants with overlapping names through access, job, export, backup and recovery tests. Keep first-party integrations optional. The [pilot](PILOT.md#integration-checks-without-live-access) exercises local substitutes before any live integration. A connector with permission to report an incident cannot deploy a patch or change a firewall.

## From history to an incident

1. Store dated software and configuration observations with the source, observed time and ingestion time. Retain only allowed event attributes such as a route template, method, size bucket, decision, revision and inspection status. Avoid raw URLs and identifiers embedded in paths.
2. When an advisory changes, use the inventory valid at the event time. Record the advisory revision, rule digest, evaluated interval, unavailable fields, gaps and counts. Keep prior results when the sources change. Bound the work so an advisory refresh cannot starve live inspection.
3. For simulation, evaluate the current and proposed rules on identical inputs in isolation. If either decision requires absent data, classify the pair as unevaluable. Never replay requests against a live upstream. Use reviewed traffic summaries for baselines and exclude incidents, outages and synthetic checks from learning.
4. Deduplicate leads by tenant, service, advisory and source event. Record a separate incident owner, evidence references, UTC timeline and review status. A time-limited evidence hold must preserve only approved fields, record the approver and audit all exports. Hash the export manifest and verify it on import.
5. Require a human disposition for investigation findings. A patch or rule change can resolve an exposure while the investigation remains open.

The [five optional AI roles](../FEATURES.md#optional-ai-roles) work from approved advisory fields, synthetic cases and explicitly permitted de-identified summaries. Pilot exercises use fictional evidence. Keep the author and reviewer independent. Preserve sources and objections, and reject model output that cannot be validated against the restricted schema. The validator, signer and operator retain separate authority.

## How a policy changes

The first pilot should follow the same path for a rule written by a person, imported from a feed or drafted by a model.

1. Record the advisory revision, affected versions, proposed action and visibility required. Stop if the necessary fields cannot be inspected.
2. Validate syntax, scope, cost and expected matches in isolation. Simulate the policy difference, including newly permitted requests and unevaluable cases. Test legitimate workflows independently.
3. Publish a signed monitor-only revision. Compare observations with the existing policy and check that the observation window contains representative traffic.
4. Have an authorized operator approve a specific revision for one service. A change to its scope or content invalidates that approval.
5. Apply the update atomically, retain a verified fallback and compare health against the previous revision. Keep a local recovery control available.
6. After a vendor update, verify the build and any required restart on each affected instance. Retest routes and workflows before approving rule retirement. Preserve the decision history.

## Verification and recovery

**Routing and drift.** On each change and at the [scheduled interval](PILOT.md#initial-performance-and-recovery-targets), compare the approved listener, upstream identity, certificate, trust version and policy digest with the running state. Correlate a harmless synthetic request with the expected service decision. An independent observation can corroborate routing. A successful health check alone cannot establish mitigation. Downgrade coverage on stale evidence, skipped inspection or routing discrepancies. Reconcile the difference through review.

**Emergency lockdown.** Store a separately authorized restriction with scope, verified access sources, owner, reason and an absolute expiration time. Check access for administrators and monitors before arming it. Require a tested local recovery method. Activation cannot broaden access. Evaluate it alongside the current policy. Cancellation and expiry remove only that restriction. Recheck the deadline at startup and surface clock uncertainty to the local operator.

**Trust and rollback.** Keep a recovery trust root separate from the online publisher. Maintain signed, increasing trust revisions and a persistent revocation record. Verify issuer, digest, scope, validity and revision before activation. Accept an authorized local fallback only if it remains trusted, unexpired and in scope. Record the decision separately and keep the highest accepted revision. Publish restored behavior under a new revision when reconnecting. Never relax replay checks to perform a rollback.

**Key compromise.** Suspend affected promotions, distribute a root-authorized revocation and replacement, and re-evaluate active and fallback bundles. Verify an offline recovery package independently. If neither bundle is trusted, use the service's documented outage decision. Flag stale trust on disconnected nodes until they receive a current update.

**Certificates and backups.** Isolate issuance and renewal permissions from policy signing. Validate the certificate chain, name, key pairing and validity before an atomic switch. Retain the last valid certificate on renewal failure. Encrypt backups and verify each restore on an isolated host with outbound delivery and public listeners disabled. Reconcile trust and revocation state with a current independent source before allowing activation. Record the recovery time and last verified backup.

## Failure behavior

A failure policy is part of each service profile. The pilot must demonstrate the following outcomes before a wider rollout.

| Failure | Required response |
| --- | --- |
| Feed unavailable or stale | Keep existing policy and show data age. Avoid a new claim of coverage. |
| AI provider offline | Pause model-assisted work. Continue inspection and allow manual review. |
| Controller unreachable | Keep the last verified policy within its validity window. Permit local emergency recovery and reconcile changes on reconnect. |
| Invalid update | Reject the revision before activation. Record the issuer, reason and active revision. |
| Expired or revoked trust | Suspend promotion. Revalidate the current and fallback bundles against the latest trusted state. Alert on unresolved trust. |
| Unexpected route or certificate | Flag the path, withhold verified coverage and alert the owner. Continue to require upstream identity validation. |
| Connector offline | Keep local decisions available. Limit retries and recheck scope, approval and expiry before delivering queued work. |
| Traffic drops after promotion | Check upstream health and sample size. If the agreed rollback threshold is met, restore the prior verified policy and quarantine the change. |
| No valid fallback or expired policy | Apply the service owner's documented outage decision and alert locally. Never label uninspected traffic as protected. |
| Storage pressure | Bound queues and expose event loss. Preserve approval history and suspend policy changes if audit records cannot be written. |

## Data handling

Keep request contents in memory for inspection by default. Exclude bodies, credentials, cookies, authorization headers and raw query strings from routine logs. Test crash dumps, traces, proxy buffering, backups and exports separately. Log rotation alone does not prevent leaks.

Telemetry starts disabled. Any later exchange must show exactly which fields will leave the installation, support withdrawal and work independently of local enforcement.

## Open engineering decisions

Choose the proxy and rule engine after measuring parser consistency, TLS compatibility, latency and update behavior against the [proposed lab budgets](PILOT.md#initial-performance-and-recovery-targets). Record hardware, concurrency and failure cases alongside results. Do not publish a sizing recommendation until those measurements exist.
