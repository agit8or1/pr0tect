# Candidate for independent review

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/e35d0bf65ce7bb640fa542ca3283e9c5e6dfa5c4) · [Verification runs](https://github.com/agit8or1/pr0tect/actions/workflows/verification.yml) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `4bcf37720371b110576f01fb5879fa6ccf4db7dd2b1df8dd77a85753e2c7c222` |
| Canonical review subject | `25c8f278d303e126f3177e1ee8a9f1b6ce9e5c2c9921ce3402cdc20ea2baced3` |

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

Review the [live request indicator pack](WEB_SERVICES.md#review-basic-request-indicators) for bounded parsing, detection gaps, false positives, per-request count semantics, downgrade compatibility and privacy. Its three literal patterns are not a comprehensive WAF signature set. Review the distinction between unavailable-body counters and actual enforcement. No independent assessment has been granted.

Review the [persistent route pause and resume](WEB_SERVICES.md#pause-and-resume-a-service) for interruption semantics, startup and backup behavior, failed storage writes, late TLS callbacks, separate listener isolation and downgrade compatibility. The local checks are not independent review.

Review [live destination health](WEB_SERVICES.md#destination-health) for the fixed-address, credential-free HEAD check, cancellation at pause/removal, bounded concurrent probes, stale status and distinction between destination and client traffic. Confirm the probe is safe for the intended application and measure its cost during sustained traffic on target hardware. No release approval is implied.

Review [moving a paused destination](WEB_SERVICES.md#change-a-paused-destination) for fixed-address validation, TLS identity preservation, transactional failure handling, explicit resumption and unchanged policies. Review the HTTP/2 response batching for bounded buffers, peer flow control, stream reset, sequential sessions, audit integrity and shared-runner timing limitations. These checks are not independent findings.

Review [paused gateway port recovery](WEB_SERVICES.md#change-a-paused-gateway-port) for saved route reservations, the bind-only check, explicit resume, transactional failure and client routing changes. Confirm a port can become busy again between save and resume. No independent approval is implied.

Review [client traffic observations](WEB_SERVICES.md#verify-client-traffic) for authorization of status reads, instance lifetime, counter semantics, stale-status handling, traffic attribution and separation from health and demo activity. The instance marker is ephemeral, not an authentication credential. Independent review must confirm the observation cannot be mistaken for a per-client trace or actual application validation.

Review the [Add service connection review](WEB_SERVICES.md#add-an-https-service) for bind-only preflight, no traffic or port reservation before activation, the second destination check and bind at activation, authenticated idempotent cancellation, monotonic expiry, loss of acknowledgement and clearing private review material. A bind check is not a route reachability or application validation.

Review [destination TLS trust recovery](WEB_SERVICES.md#change-a-paused-destination) for private CA bundle parsing, explicit system-store selection, verified saved hostname, no listener or trust downgrade during the check, atomic configuration updates and paused backup/recovery. Confirm the guidance is comprehensible to a new administrator and that issuer material is obtained securely. These are implementation and fixture scopes, not independent findings.

Review [new TLS upload validation](WEB_SERVICES.md#add-an-https-service) for strict file roles, bounded PEM parsing and key matching before any destination connection, field-specific errors without disclosing material, renewal hook consistency, saved-route backward compatibility and the absence of any implicit change to the stored trust setting. Previously accepted combined material is not automatically rewritten. This scope is not independent review.

Review [resuming a paused service in monitoring](WEB_SERVICES.md#pause-and-resume-a-service) for explicit confirmation of reduced enforcement, unchanged route identity and rules, failure atomicity, staged-update exclusion, protocol validation and durable recovery. Confirm the administrator understands that policy violations will be forwarded until blocking is explicitly enabled again. Automated fixture observations are not independent findings.

Review [custom destination health paths](WEB_SERVICES.md#health-path-compatibility) for literal-path restrictions, credential-free HEAD to the fixed private destination with hostname and TLS validation, default storage compatibility, atomic paused changes, unchanged forwarding/inspection, encrypted recovery and incompatible software selection. Confirm administrators can identify a safe HEAD endpoint and understand that successful health checks neither test client access nor prove application security. No independent findings are implied.

Review the [bounded upstream request write change](../pr0tect/transport.py) for complete serialization, unchanged HTTP framing and filtering, authorization immediately before the first write, per-client session ownership and closure on denial or error, and bounded body size. Verify the performance evidence independently; the batching fixture does not establish sustained capacity.
