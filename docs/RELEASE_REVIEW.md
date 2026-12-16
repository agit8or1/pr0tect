# Candidate for independent review

[Managed features and remaining field work](MANAGED_ROADMAP.md)

[Build inventory](build-subject.json) · [Source revision](https://github.com/agit8or1/pr0tect/commit/c4459b6d8d44a3f9008037f96c862bc674931e76) · [Verification runs](https://github.com/agit8or1/pr0tect/actions/workflows/verification.yml) · [Release findings](OPERATIONS.md#build-review)

**Hold.** No independent assessor has signed findings for this candidate. The build is for isolated testing. The package identity covers tracked application files, examples and pinned runtime requirements. It excludes tests, local state, certificates, documentation and generated reports.

| Identity | SHA-256 |
| --- | --- |
| Package file table | `53585314abb0f26ee000b7cc95187c9d5def09b7e6705ca2406a2d1c9f548432` |
| Canonical review subject | `c60b4d2ffa1eb2bc1403e5d90245db2400f92414bf0d670c840837fb8809a7cc` |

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

A detached packet can contain a publisher signature over the subject and a separate reviewer signature over the assessment. The assessment binds the subject digest, SHA-256 of the original findings bytes, UTC review time and one of two outcomes, `findings-open` or `reviewed`. The [signature domains](../pr0tect/release_trust.py) separate the two roles. Obtain both Ed25519 public keys through independent trusted channels. A packet cannot supply either trust anchor. The checker preserves open findings and never authorizes deployment. Distinct keys alone cannot establish independence of the people controlling them.

Keep the report and keys outside the public repository. Only a digest, timestamp and result are returned. The [tests](../scripts/test_release_review.py) use disposable keys and fictional findings. There is no release signing identity in this repository.

## Signed web updates

The managed gateway defaults to the development channel. **Software updates** shows whether signatures are required, whether a saved review verifies under the current policy, or whether a configuration error blocks updates. Enabling enforcement before a reviewed build is available blocks installation. This repository ships no trusted keys or independent approval.

1. Obtain the publisher and independent reviewer's Ed25519 public keys separately. Verify the identities outside GitHub. Each key must be 64 lowercase hexadecimal characters representing 32 raw bytes.
2. On the VM, create a root-owned file at `/etc/pr0tect/release-trust.json` with group `pr0tect` and mode `0640`. Use the following structure, replacing both placeholders. Use an atomic rename for changes so the policy stays in place.

   ```json
   {
     "publisher": "<publisher public key>",
     "reviewer": "<reviewer public key>",
     "revoked": []
   }
   ```

3. The publisher and independent reviewer use [sign_review.py](../scripts/sign_review.py) on the same inventory. Verify the completed packet against the private report with [review_build.py](../scripts/review_build.py) before distributing it. Keep private keys and the report offline. Store only the detached JSON packet in `/etc/pr0tect/reviews/<40-character-app-revision>.json` with the same ownership and permissions. Use a root-owned directory with group `pr0tect` and mode `0750`. If that file is absent the updater looks for `docs/release-evidence.json` at the exact GitHub commit containing the inventory. A malformed local packet blocks the update. The packet limit is 4096 bytes.
4. Use **Check GitHub** and review the revision and timestamp before **Install & restart**. The updater checks the signed report digest and result. Only the offline verifier compares the actual findings. The service rejects open findings, future dates, changed manifests and invalid signatures. Rollback checks saved evidence against the current keys, so the first signed installation cannot roll back to an unsigned build.
5. To withdraw a revision, add its full application commit hash to `revoked`. This blocks future selection and does not stop a running gateway. A key change invalidates previous reviews under the old key. Preserve verified backups and the policy for recovery. The repair installer refuses to replace a gateway with a configured policy.

This controls web update selection. It does not attest the initial installer, operating system, Python environment or health of the host. The running service must already be trusted. A signed review does not establish production readiness.

## Compare a running installation with this review subject

From a trusted checkout on the Linux guest, first verify the checkout against the expected review subject. Then run the read-only inventory as the service account. Keep the inventory private.

```bash
PYTHONPATH=. python3 scripts/review_build.py
sudo -u pr0tect /usr/bin/python3 -I - "$(cat docs/build-subject.json)" < scripts/installed_inventory.py
```

The second command checks the selected application file table and revision, compares installed Python distribution metadata with direct pins and lists additional packages. It also checks the installed Debian packages for ModSecurity, CRS and Certbot. A missing host dependency, changed pin or mismatched application returns a nonzero exit code. Review unpinned distributions separately. This records local metadata and files on disk. It cannot authenticate the checkout, attest loaded process memory, verify dependency binaries or replace signed independent findings.

## Verify the public update path

For a new beta, run the following checks from a complete checkout with the project dependencies. Use the previous and proposed main commit IDs in that order. The examples use the beta.6 and beta.7 publications.

```bash
before=586eb5b73e411d388124250536367e2a17019118
after=8f68f397564b6393902623be42b07d10a3366f62
python scripts/review_build.py
PYTHONPATH=.:scripts python scripts/check_published_update.py --offline "$before" "$after"
```

The offline check reads committed files, verifies ancestry and checks that the version increases. It compares the fresh and repair instructions with both pinned scripts and the selected package. Run the online check once the proposed commit is public on main.

```bash
PYTHONPATH=.:scripts python scripts/check_published_update.py "$before" "$after"
```

The online check requires the expected tip to still be current. It downloads both public archives into temporary directories, verifies their file tables, checks the installer hashes, and exercises the updater without an independent signature policy. It never executes a downloaded script, selects a package or restarts a gateway. Signed-policy installations still require valid release evidence.

The [beta.7 verification](gateway-evidence/publication.json) recorded a beta.7 offer for beta.6 and a current result for beta.7. This verifies discovery and package integrity. Installation, restart and rollback on a field VM remain separate tests.
