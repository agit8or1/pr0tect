# Candidate for independent review

[Managed features and remaining field work](MANAGED_ROADMAP.md)

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/0744423b98f62a5f2fcc99069b70d1be5c1e6545) · [Verification runs](https://github.com/agit8or1/pr0tect/actions/workflows/verification.yml) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `2c66ed3b853570bc444001d83d05839f98d676e88d9e7032a6c7ef49b0012ce8` |
| Canonical review subject | `9fa8c82d6231bd20a07b2eaec7746e64b7ca43afe19ada16107b9ac2dd952c8e` |

## Review scope

Review the [remote transport rehearsal](TRANSPORT.md#rd-gateway-transport-rehearsal) for verified TLS, transport separation, cleanup and explicit native coverage gaps.

Review [offline firewall previews](FIREWALL_PREVIEW.md) for scope, authentication of records, expiry and rollback. Check [PHP paths and WebDAV](APPLICATION_LABS.md#webdav-transport) for strict literal matching, metadata exposure and body limits.

Review the [SSH adapter](SSH.md) for source restrictions, session attribution, key isolation and disposal after disconnect.

Review [SDK grants and incident plans](CONNECT.md), [provider limits](AI_REVIEW.md) and [protocol certificate handoff](TLS_LAB.md#protocol-handoff). Verify which actions cross a trust boundary and which are simulated.

Check [gateway failover](AVAILABILITY.md) for stale state and trust selection. Review [delegation](CUSTOMERS.md#delegated-site-reviews) for revocation and secret handling and the [offline network report](NETWORK_REPORT.md) for source scope and stale data.

Review [mail](MAIL.md) for TLS validation and data retention, [identity decisions](IDENTITY_GATE.md) for replay and shared-address handling, and [patch evidence](REM0TE.md) for scope, freshness and separation of approval keys.

Review the [DNS lab](DNS.md) for loopback isolation, framing, exact exceptions, response validation, administrator access and listener cleanup.

Check [automatic monitoring](../pr0tect/health_watch.py) for certificate changes, revoked access, request attribution, stale results and cleanup during cancellation. Verify that ordinary requests remain audited while checks run. Review report permissions, exported fields and isolation between workspaces, including [dependency relationships](../pr0tect/dependencies.py). Check the effect of stale observations on incident timing. Verify [maintenance windows](../pr0tect/maintenance.py) for scope, signature checks, clock changes, cancellation, resumption and an origin outage spanning expiry.

Review the [service wizard](../pr0tect/onboarding.py) for authorization, temporary certificate handling, destination restrictions, failure handling, review expiry and atomic profile and policy writes. A passing local check establishes no external coverage.

Review the [transport lab](TRANSPORT.md) for session cleanup and resource limits. Review [signed alert intake](CONNECT.md) for connection scope, stale bindings, replay after restore and offline key enrollment. Check the [container configuration](CONTAINER.md) separately from the application digest. Review volume isolation, enrollment, restart validation and the lifetime of lab CA material. Evaluate [recall polling](OFFLINE.md#optional-https-recall-checks) during publisher outages and verify [reviewer independence](HONEYPOT.md#independent-review-of-counts).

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
