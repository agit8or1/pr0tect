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
| Optional model workers | Draft and critique candidates from approved advisory fields | No signing credentials, direct deployment rights, customer traffic or administrative tools |
| Isolated validator | Parse candidate rules, replay synthetic fixtures and enforce resource limits | No access to customer networks or production credentials |
| Publisher | Bind the approved digest to a service, revision and validity window | Sign only reviewed artifacts using a separate key |
| Event store | Record decisions, health and evidence references | Retain minimal metadata under a configurable deletion schedule |

## How a policy changes

The first pilot should follow the same path for a rule written by a person, imported from a feed or drafted by a model.

1. Record the advisory revision, affected versions, proposed action and visibility required. Stop if the necessary fields cannot be inspected.
2. Validate syntax, scope, cost and expected matches in isolation. Include known legitimate behavior and record failures as well as passes.
3. Publish a signed monitor-only revision. Compare observations with the existing policy and check that the observation window contains representative traffic.
4. Have an authorized operator approve a specific revision for one service. A change to its scope or content invalidates that approval.
5. Apply the update atomically, retain a verified fallback and compare health against the previous revision. Keep a local recovery control available.
6. After a vendor update, verify the installed version and residual exposure. Test the service before retiring the temporary rule. Preserve the decision history.

## Failure behavior

A failure policy is part of each service profile. The pilot must demonstrate the following outcomes before a wider rollout.

| Failure | Required response |
| --- | --- |
| Feed unavailable or stale | Keep existing policy and show data age. Avoid a new claim of coverage. |
| AI provider offline | Pause model-assisted work. Continue inspection and allow manual review. |
| Controller unreachable | Keep the last verified policy within its validity window. Permit local emergency recovery and reconcile changes on reconnect. |
| Invalid update | Reject the revision before activation. Record the issuer, reason and active revision. |
| Traffic drops after promotion | Check upstream health and sample size. If the agreed rollback threshold is met, restore the prior verified policy and quarantine the change. |
| No valid fallback or expired policy | Apply the service owner's documented outage decision and alert locally. Never label uninspected traffic as protected. |
| Storage pressure | Bound queues and expose event loss. Preserve approval history and suspend policy changes if audit records cannot be written. |

## Data handling

Keep request contents in memory for inspection by default. Exclude bodies, credentials, cookies, authorization headers and raw query strings from routine logs. Test crash dumps, traces, proxy buffering, backups and exports separately. Log rotation alone does not prevent leaks.

Telemetry starts disabled. Any later exchange must show exactly which fields will leave the installation, support withdrawal and work independently of local enforcement.

## Open engineering decisions

Choose the proxy and rule engine after measuring parser consistency, TLS compatibility, latency and update behavior. Set performance budgets against a recorded workload before testing. Record hardware, concurrency and failure cases alongside results. Do not publish a sizing recommendation until those measurements exist.
