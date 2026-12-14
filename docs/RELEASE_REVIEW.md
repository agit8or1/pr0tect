# Candidate for independent review

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/eba0d4403997104763ee1684864139303c649c53) · [Verification run](https://github.com/agit8or1/pr0tect/actions/runs/49296276260) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `3d69185684c05973247170f872acf325c5dc03ff23749a3ac53010ac8c4bbf1e` |
| Canonical review subject | `07a69fd88ab6f73d1126fd4610b45c92a1ddb518605bd8d0df62bca2767c74d0` |

## Review scope

Review the [transport lab](TRANSPORT.md) for session cleanup and resource limits. Review [signed alert intake](CONNECT.md) for connection scope, stale bindings, replay after restore and offline key enrollment. Check the [container configuration](CONTAINER.md) separately from the application digest. Evaluate [recall polling](OFFLINE.md#optional-https-recall-checks) during publisher outages and verify [reviewer independence](HONEYPOT.md#independent-review-of-counts).

Review [signed advisory handling](OFFLINE.md) for independent root enrollment, issuer revocation, clock changes and separation of signed and manual inputs. Assess recall delivery delays, rollback of stored trust state and recovery of suspended trials before deployment.

Review [customer exports and template previews](CUSTOMERS.md) for authorization, redaction, freshness and separation across tenants. Confirm stale plans and damaged control evidence fail safely. The review must cover both saved files and dashboard responses.

Review [custom rules](CUSTOM_RULES.md) for transaction scope, signature stability, parser limits, skipped checks, preview accuracy and privacy. Confirm that an administrator can distinguish a single JSON rule from a method-and-route pause.

Review [operator traffic controls](TRAFFIC.md) for administrator authorization, link handling, false positives on shared addresses, service isolation, restart behavior and recovery during an audit outage. The local synthetic checks do not provide independent approval.

| Area | Evidence to inspect | Decision still needed |
| --- | --- | --- |
| Trust and service scope | [Signer changes](TRIAL.md#rule-review), [controller tests](../scripts/test_rollout.py) | Assess key separation, revocation and rollback across an actual management outage. |
| Session isolation | [Session behavior](GATEWAY.md#sequential-sessions), [session tests](../scripts/test_sessions.py) | Verify sequential HTTP/1.1 and HTTP/2 exchanges, client separation and identity rotation. |
| Worker pool | [Process boundaries](WORKERS.md#connection-and-policy-ownership), [worker tests](../scripts/test_pool.py) | Review [certificate handoff and rollback](TLS_LAB.md#external-renewal-and-rollback), descriptor ownership, policy snapshots, global rate budgets, certificate changes, shutdown and evidence gaps during worker loss. |
| Privacy | [Audit writer](../pr0tect/journal.py), [incident cases](../pr0tect/operations.py) | Inspect operator permissions, retained fields, local journal files and the response-to-commit loss window. |
| Operations | [Failure exercise](OPERATIONS.md#failure-behavior), [backup restore](OPERATIONS.md#backup-and-recovery) | Review outage choices, host recovery, stale inventory and reporting opt-ins. |
| Capacity | [Short trials](CAPACITY.md), [workload and thresholds](PILOT.md#initial-performance-and-recovery-targets) | Review the five missed comparisons and repeat the fixed workload on dedicated hardware. |

## Evidence handling

The [offline verifier](../scripts/review_build.py) rebuilds the package table from the checked-out tracked files, compares the pinned digest and checks every entry in the inventory. The file table hashes each package path in sorted order followed by a zero byte and the file's lowercase hexadecimal SHA-256. The subject digest covers the entire inventory as sorted compact JSON.

A detached packet can contain a publisher signature over the subject and a separate reviewer signature over the assessment. The assessment binds the subject digest, SHA-256 of the original findings bytes, UTC review time and one of two outcomes, `findings-open` or `reviewed`. The [signature domains](../scripts/review_build.py) separate the two roles. Obtain both Ed25519 public keys through independent trusted channels. A packet cannot supply either trust anchor. The checker preserves open findings and never authorizes deployment. Distinct keys alone cannot establish independence of the people controlling them.

Keep the report and keys outside the public repository. Only a digest, timestamp and result are returned. The [tests](../scripts/test_release_review.py) use disposable keys and fictional findings. There is no release signing identity in this repository.
