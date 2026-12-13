# First web pilot

[Overview](../README.md) · [Acceptance criteria](../ROADMAP.md) · [Architecture](ARCHITECTURE.md) · [Scoring](DEVELOPMENT_STATUS.md)

**Proposed target lab tests.** The [local gateway rehearsal](GATEWAY.md) is available separately. All examples below use fictional services. The [short preflight](OPERATIONS.md#capacity-preflight) records initial measurements. Full-load testing and release approval are pending.

The first exercise follows one IIS application from an advisory through the vendor fix. Use a second, synthetic tenant and service as isolation controls. Run separate compatibility tests for Apache and Nginx. The pilot needs no hosted AI, production credentials or live MSP connections.

## An advisory arrives on Friday

An operator needs to decide whether to investigate earlier requests, restrict access or wait for the next maintenance window. The following example shows what a report should say when evidence is incomplete.

| Question | Illustrative result for the Atlas portal |
| --- | --- |
| Is this service affected? | A dated inventory record places the installed component in the affected range. One private replica has stale inventory. |
| What did we check? | The requested window covers seven days. Five days of event metadata remain. Collection stopped for 20 minutes on Wednesday. |
| Was there earlier activity? | Two events match the advisory's available metadata. The first was observed on Tuesday at 14:10 UTC. Neither event establishes compromise. |
| What can we mitigate? | The public web route passed the policy check. A second route lacks a current check. Overall coverage is partial. |
| What would change? | Of 1,000 sample requests, 2 would be newly denied, 1 newly allowed, 987 unchanged and 10 unevaluable. Review the changed decisions before promotion. |
| Who owns the next step? | The service owner must verify the second route and patch both instances. The incident owner must investigate the two leads independently. |

A fleet view should count distinct services by tenant and advisory revision. Display affected, publicly exposed, mitigation verified, needing investigation and patch verified as separate, potentially overlapping counts. Link each count to its underlying evidence and gaps.

## Policy comparison

The [example](../scripts/pilot_example.py) prints JSON for the history and policy comparison rows above. It uses a fictional build identifier and ordinary workflow labels. It checks event times against inventory, excludes a second tenant and compares two simple sets of denied route and method pairs. The proposed policy would interrupt two publishing requests and newly allow one preview. Ten requests lack a method, so their outcomes remain unknown.

The collection gap is part of the sample data. The example has no live traffic, exploit detection, enforcement or customer log import.

The [offline method reviewer](GATEWAY.md#method-replay) separately reproduced all four counts with 1,000 synthetic request observations. It compares method decisions for one existing route without blocking traffic.

## Acceptance walkthrough

| Step | Exercise | Pass condition |
| --- | --- | --- |
| 1. Inventory | Import two dated records, one stale record and an unrelated tenant with the same hostname. | Resolve the correct service and historical version. The stale replica is unknown. No record crosses tenant boundaries. |
| 2. Look back | Introduce a new advisory, revise it, repeat the import and withdraw it. Include an unavailable field and an interval of missing logs. | The first run finds the expected leads. The next preserves the earlier result. Retries do not duplicate cases. Gaps remain visible after withdrawal. |
| 3. Simulate | Compare the active and candidate policies on the same fixtures. Include logins, uploads, API calls and a request that needs a field absent from history. | All four outcome counts reconcile to the sample size. Highlight a newly allowed request and a legitimate workflow that would be denied. No traffic is forwarded during replay. |
| 4. Approve | Promote a tested revision for the selected service. Change one field after approval and try the modified revision. | The changed revision requires new approval. The synthetic control stays in monitor mode. A model cannot approve a change. |
| 5. Verify | Check the intended path and policy digest, then change a lab route and let one check expire. | The affected coverage drops promptly. One alert identifies the gap. A fresh successful check is required to recover. |
| 6. Restrict and recover | Activate a preapproved access profile, disconnect the controller and restart the gateway. Exercise cancellation and expiry separately. | The operator retains local access. Restart does not extend the deadline. Expiry removes only the temporary restriction and preserves later authorized changes. |
| 7. Investigate | Preserve permitted evidence, retry an incident update, rotate a signing key and restore an older backup in isolation. | One case retains its UTC history. A revoked key stays revoked. The restored host cannot send events or activate stale policy. |
| 8. Patch | Patch one instance, then both. Verify any required restart, repeat workflow tests and request rule retirement. | A partial rollout cannot close the issue. Retiring a rule requires evidence and an explicit decision. The independent investigation stays open until reviewed. |

## Initial performance and recovery targets

These are starting budgets for a reproducible lab run, subject to review before testing. They are not measured capabilities, sizing guidance or service commitments.

Use a dedicated Linux gateway VM with 4 vCPUs and 8 GiB RAM. Run the client and upstream separately. Pin the ruleset, proxy, TLS settings and fixture versions. Compare the same proxy with inspection disabled and enabled. Warm up for five minutes, then run three 15-minute trials per configuration. Publish every trial and report HTTP/1.1 and HTTP/2 separately.

| Measure | Proposed pass condition |
| --- | --- |
| Load | Sustain 250 requests per second across 200 concurrent connections. Use 80% small reads, 15% 8 KiB JSON submissions and 5% 256 KiB uploads. |
| Added latency | At the same offered load, add at most 5 ms at p95 and 15 ms at p99 for small reads and JSON. Report p50 and upload latency separately. |
| Resources and correctness | Average CPU at most 75% of the VM allocation, gateway peak resident memory at most 4 GiB, no unexpected denials, response changes or skipped inspections in the known-good suite. |
| Coverage checks | Check every five minutes and after policy or routing changes. Mark a path unverified after two missed intervals. Notify the operator on loss and recovery. |
| Local recovery | Restore the last authorized behavior within 30 seconds of a rollback decision. Remove an expired emergency restriction within five seconds on a running host. Check expiry before accepting traffic on restart. |
| Backup recovery | Back up daily and after trust or policy changes. Verify each backup in isolation. Recover a fresh lab host within 30 minutes, with an alert if the latest verified backup is older than 24 hours. |

Count any missed target as an open finding. Record the workload, observed result and owner. A change to a target needs a dated rationale and a new run.

## Integration checks without live access

Use local test doubles and fictional customer IDs in P6. Each adapter must reject a mismatched tenant, duplicate event or revoked capability. Exercise offline queues and bounded retries with the adapter disabled. Live adapters require separate [F4 reviews](../ROADMAP.md#f4).

| Integration | First test |
| --- | --- |
| Agit8or Connect | Pair a tenant, limit operations, reject replay and revoke the pairing while work is queued. |
| Clientst0r | Open one Customer 360 incident, append evidence and update recovery without closing an outstanding investigation. |
| Rem0te | Import version, component, observation time and restart state. Mark stale data unknown and keep patch deployment subject to separate authorization. |
| OPNManager | Preview a scoped firewall restriction with an owner, approval, expiry and reversal. Simulate rejection and timeout without silently expanding scope. |
| m0nitor | Compare independent path and availability observations with local checks. Escalate disagreements without exporting payloads. |

Publish redacted test evidence, remaining gaps, recovery steps and the phase review alongside the [progress report](DEVELOPMENT_STATUS.md).
