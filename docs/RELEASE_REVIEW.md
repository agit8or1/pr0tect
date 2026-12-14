# Candidate for independent review

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/312d3c026e6107a743467d854282100d500d29a4) · [Verification run](https://github.com/agit8or1/pr0tect/actions/runs/49184241263) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `c2c7b9a8289f50101b972d750dfefeeee2febf9f592d18d52cc9ff9fdc792050` |
| Canonical review subject | `3ca1aeec257bb7860e4ea868cc12f79456fc321881f52f5be0e8141bdd4a704f` |

## Review scope

| Area | Evidence to inspect | Decision still needed |
| --- | --- | --- |
| Trust and service scope | [Signer changes](TRIAL.md#rule-review), [controller tests](../scripts/test_rollout.py) | Assess key separation, revocation and rollback across an actual management outage. |
| Session isolation | [Session behavior](GATEWAY.md#sequential-sessions), [session tests](../scripts/test_sessions.py) | Verify sequential HTTP/1.1 and HTTP/2 exchanges, client separation and identity rotation. |
| Privacy | [Audit writer](../pr0tect/journal.py), [incident cases](../pr0tect/operations.py) | Inspect operator permissions, retained fields, local journal files and the response-to-commit loss window. |
| Operations | [Failure exercise](OPERATIONS.md#failure-behavior), [backup restore](OPERATIONS.md#backup-and-recovery) | Review outage choices, host recovery, stale inventory and reporting opt-ins. |
| Capacity | [Short trials](CAPACITY.md), [workload and thresholds](PILOT.md#initial-performance-and-recovery-targets) | Review the five missed comparisons and repeat the fixed workload on dedicated hardware. |

## Evidence handling

The [offline verifier](../scripts/review_build.py) rebuilds the package table from the checked-out tracked files, compares the pinned digest and checks every entry in the inventory. The file table hashes each package path in sorted order followed by a zero byte and the file's lowercase hexadecimal SHA-256. The subject digest covers the entire inventory as sorted compact JSON.

A detached packet can contain a publisher signature over the subject and a separate reviewer signature over the assessment. The assessment binds the subject digest, SHA-256 of the original findings bytes, UTC review time and one of two outcomes, `findings-open` or `reviewed`. The [signature domains](../scripts/review_build.py) separate the two roles. Obtain both Ed25519 public keys through independent trusted channels. A packet cannot supply either trust anchor. The checker preserves open findings and never authorizes deployment. Distinct keys alone cannot establish independence of the people controlling them.

Keep the report and keys outside the public repository. Only a digest, timestamp and result are returned. The [tests](../scripts/test_release_review.py) use disposable keys and fictional findings. There is no release signing identity in this repository.
