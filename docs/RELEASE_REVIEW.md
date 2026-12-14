# Candidate for independent review

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/12f7fa491291f22a7db092605dcce8ca257bda35) · [Verification run](https://github.com/agit8or1/pr0tect/actions/runs/49275067037) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `4f0f20b1820bf3950ec3130019a8077b77d7290e3c548e7a794f93f2ab482e2a` |
| Canonical review subject | `4a69ffb6efa16abbc99e41b11fca027bf013744120f013c95217d1bd8ae4caec` |

## Review scope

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
