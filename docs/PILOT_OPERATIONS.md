# Pilot operations and release review

[Status](../README.md#development-status) · [Trial evidence](TRIAL.md) · [Target workloads](PILOT.md#initial-performance-and-recovery-targets) · [Build verification](https://github.com/agit8or1/pr0tect/actions/runs/49173524334)

**Release decision, December 13, 2026. Hold.** The lab demonstrated a signed rule trial and recovery for a single loopback service. Capacity at the target load and independent release review remain open. No build has been approved for a public pilot.

## Service operations

The [operator module](../pr0tect/operations.py) exports an authenticated decision chain with advisory, assessment, rule, revision, approval, unresolved listener count and rollback references. Exports contain service metadata and must stay private. They are created exclusively with owner permissions. The local authentication tag depends on the workspace secret.

The evidence vault keeps the most recent 500 decoy observations for up to seven days. An administrator can hold a redacted copy in a scoped case for at most 30 days. The case records the owner, time, source hashes, disposition and export history. Expired copies are purged when the case store opens or checks retention. Already exported files require separate access and deletion controls. A policy rollback or patch does not close an investigation.

The [operations exercise](../scripts/operations_lab.py) alternated eight batches of four synthetic HTTPS decoy requests with a permitted and denied gateway request in each batch. All 32 decoy responses were empty 404s. All 16 gateway decisions matched expectations. The dormant listener remained separate, stopped cleanly and made no outbound submissions. Private and community channels used different preview tickets and were cancelled separately. The incident retained 32 redacted hashes, remained open across rollback and expired after a separate operator disposition. No actual reports were sent.

A local notification queue holds up to 64 pending entries. It sends only a scoped condition, state, timestamp and finding digest to a supplied callback. Retries occur after two and four seconds, then the entry is counted as dropped. Identical drift is suppressed and reconciliation emits a recovery event. Pending notices are memory-only. The drift comparison covers routes, trust authority, certificate identity and policy digest. It never rewrites configuration.

The [disconnected pairing contracts](../pr0tect/contracts.py) accept only an approved tenant, service, capability and pairing generation. Test doubles covered incident updates, observation freshness, expiring firewall previews and health reports. Replayed events, wrong tenants and revoked grants failed. No customer system, hosted model, firewall or integration was contacted.

## Failure behavior

The [outage tests](../scripts/test_operations.py) and [trial exercise](../scripts/pilot_lab.py) used only synthetic requests. The expected status codes refer to the selected trial route.

| Injected condition | Observed client behavior | Operator evidence |
| --- | --- | --- |
| No remote controller | Matched POST returned 403 until local rollback, then 200 | Quarantined candidate and rollback reason |
| Missing advisory snapshot | Existing trial continued returning 403 | Failed refresh retained previous data and stopped a new assessment |
| Isolated worker unavailable | Existing trial continued returning 403 | Assisted assessment quarantined. Manual path still available |
| SQLite rejected event writes | GET returned 200 and matched POST returned 403 | Unlogged disable failed. The next retained event reported two losses |
| TLS origin stopped | Allowed GET returned 502 and denied POST remained 403 | Gateway did not forward the denied request |
| Replayed or altered publication | Existing monitor revision remained active | Rejection recorded before promotion |
| Ineligible or revoked signing key | Trial reverted to its underlying monitor behavior | Local suspension recorded. No protection credit |

The gateway keeps 1,000 request records per service. Additional test records forced rotation. The retained fields excluded a synthetic secret sent in headers, cookies, body and query. Simulated write errors cover the event path. Physical disk exhaustion, crash dump handling and retention of management history still need operational testing.

## Capacity preflight

[Measurements](capacity.json) were collected on Debian 13, Linux 6.18.64, Python 3.12.16, an AMD EPYC 9V74 host with 10,206,448 KiB visible memory. One process hosted the gateway, synthetic origin and clients. Every client established a new loopback TLS connection. HTTP/2 used one stream per connection. Four clients issued 100 requests per trial after one warm-up request. Each trial used 80 small reads, 15 JSON submissions of 8 KiB and five uploads of 256 KiB. Protocols and inspection states were measured separately. An in-process test substitute bypassed the inspector only for the baseline.

The first run marked all 30 inspection-enabled uploads incomplete under the default 64 KiB budget. A second run approved 256 KiB of uncompressed metadata inspection for the upload route alone. The default and compressed expansion caps remain 64 KiB. The [policy parser](../pr0tect/policy.py) bounds the opt-in by both the configured route size and 256 KiB. The repeated 1,200 requests produced no changed responses. All 600 inspection-enabled decisions had complete method, size and type metadata. This check does not examine arbitrary file contents.

Each latency cell shows p50 / p95 / p99 in milliseconds. CPU is process time divided by elapsed time. Client threads may consume more than one core. Peak memory is the process high-water mark, including the clients and origin.

| Protocol | Trial | Inspection | Req/s | CPU | Peak MiB | Read ms | JSON ms | Upload ms |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| http/1.1 | 1 | Off | 92.0 | 120.9% | 60.3 | 25.78 / 74.6 / 86.99 | 27.69 / 45.05 / 45.05 | 34.74 / 144.06 / 144.06 |
| http/1.1 | 1 | On | 76.5 | 131.3% | 60.3 | 32.08 / 69.44 / 104.69 | 50.75 / 173.81 / 173.81 | 56.39 / 88.8 / 88.8 |
| http/1.1 | 2 | On | 73.7 | 140.0% | 60.3 | 41.88 / 72.37 / 146.94 | 39.66 / 90.51 / 90.51 | 41.73 / 44.76 / 44.76 |
| http/1.1 | 2 | Off | 79.0 | 132.4% | 60.3 | 40.58 / 63.75 / 72.9 | 51.9 / 70.09 / 70.09 | 54.93 / 66.76 / 66.76 |
| http/1.1 | 3 | Off | 75.9 | 142.5% | 60.3 | 42.71 / 73.02 / 86.36 | 46.05 / 185.52 / 185.52 | 53.41 / 85.88 / 85.88 |
| http/1.1 | 3 | On | 91.6 | 146.5% | 60.3 | 24.97 / 80.79 / 176.98 | 25.11 / 64.62 / 64.62 | 28.74 / 67.22 / 67.22 |
| h2 | 1 | Off | 109.4 | 99.6% | 60.3 | 28.4 / 38.45 / 82.82 | 29.7 / 69.96 / 69.96 | 42.33 / 83.5 / 83.5 |
| h2 | 1 | On | 108.5 | 99.4% | 60.3 | 31.27 / 50.88 / 57.12 | 35.97 / 44.72 / 44.72 | 49.32 / 51.89 / 51.89 |
| h2 | 2 | On | 89.8 | 99.4% | 60.3 | 34.42 / 81.87 / 147.61 | 29.28 / 42.33 / 42.33 | 38.82 / 52.56 / 52.56 |
| h2 | 2 | Off | 109.1 | 99.8% | 60.3 | 29.19 / 46.8 / 51.05 | 34.38 / 69.79 / 69.79 | 42.08 / 85.08 / 85.08 |
| h2 | 3 | Off | 102.4 | 99.9% | 60.3 | 31.14 / 50.07 / 63.06 | 35.96 / 41.9 / 41.9 | 50.28 / 60.97 / 60.97 |
| h2 | 3 | On | 96.9 | 99.9% | 60.3 | 35.07 / 53.95 / 54.9 | 38.25 / 48.21 / 48.21 | 53.45 / 58.51 / 58.51 |

**Initial finding.** The earlier build capped active requests at 32. Inspection-enabled trials measured 73.7 to 108.5 requests per second. Several paired p95 and p99 differences exceeded the proposed 5 ms and 15 ms budgets. The small samples, unsynchronized load and shared process prevent attributing the differences to inspection alone.

## Persistent connections

The [follow-up measurements](CAPACITY.md) used the [new session limits](GATEWAY.md#sequential-sessions), three processes and a fully synchronized audit writer. All 93,600 responses matched at 200 concurrent TLS connections. Five of six comparisons missed a latency target. [Separate timing diagnostics](CAPACITY.md#timing-diagnostics) measured client dispatch, inspection, upstream, audit and gateway scheduling delays. The earlier preflight also included a new connection per request, so the two studies cannot isolate a speedup from session reuse. Dedicated [pilot testing](PILOT.md#initial-performance-and-recovery-targets) remains open.

## Backup and recovery

[Configuration snapshots](../pr0tect/recovery.py) use AES-256-GCM with a fresh nonce and authenticated tenant, service and key identifier. They include approved service and policy records, the public authority and the signed trial. The backup excludes signing secrets, operator credentials, trust ledger and pending deliveries. The calling operator must protect the encryption key separately. The optional scheduler checks every minute, runs daily and responds to changed policy, configuration, key and authority versions. It verifies each written copy in a new database. The monitor records age, last successful check, elapsed time and stale status. These scheduler statistics reset when the process restarts.

1. Keep the destination disconnected with no listeners or integrations enabled. Obtain the current root, delegation and independent ledger from the trusted recovery source.
2. Restore into a new isolated database. Reject a damaged envelope, wrong scope or obsolete encryption key. Verify the database and review backup age, original service identity and recorded policy.
3. Confirm the current issuer and all revocations. On a fresh host every restored policy is stale until independently reconciled. The restored database cannot activate a service or send a notification.
4. Verify routes, inventory, certificate identities and upstream trust independently. Repeat workflow tests, review coverage and require a new authorization before any activation. Preserve existing case ownership and quarantine entries.

The local isolated restore took 1.44 ms for the small synthetic configuration. Corruption, obsolete keys and a backup older than a day triggered separate findings. The [fresh-runner check](../scripts/restore_lab.py) uses a public fictional test vector, rotates the authority before restore and checks that delivery, listeners and old rules stay inactive. The [second Ubuntu VM](https://github.com/agit8or1/pr0tect/actions/runs/49173524334/job/151270419747) confirmed authority epoch 2, inactive configuration and zero listeners in a 4.95 ms database restore. The public test vector must never be reused for real data. The 30-minute target for a complete host rebuild has not been measured.

## Build review

The [private package exercise](../scripts/package_cycle.py) checks a clean prior build, upgrade to the tested checkout, disconnected reversal and reactivation of the new build. It verifies a workspace canary and runs the dashboard checks at each transition. The archive and file table exclude personal state. The lab signs the manifest with an ephemeral Ed25519 test key and rejects a changed digest and a different issuer. The QA signature establishes that the verifier worked in that run. No durable release signature exists.

The build checks used 64-bit Linux, Python 3.12 with venv, ensurepip, SSL and SQLite, Bash, Git, a private writable home and an available loopback test port. The clean test environment resolved the following [runtime requirements](../requirements.txt). Versions reflect the local Python 3.12 environment.

| Component | Version | Purpose |
| --- | --- | --- |
| cryptography | 50.0.0 | Certificates, AES-GCM, Ed25519 |
| h11 | 0.16.0 | HTTP/1.1 transport |
| h2 | 4.4.1 | HTTP/2 transport |
| hpack | 4.2.0 | HTTP/2 header compression |
| hyperframe | 6.1.0 | HTTP/2 frames |
| cffi | 2.1.1 | Pinned Python dependency |
| pycparser | 3.0 | Pinned Python dependency |
| typing-extensions | 4.16.0 | Python compatibility |
| libseccomp | ABI 2 | Optional Linux isolation for the synthetic classifiers |

The [independent review packet](RELEASE_REVIEW.md) identifies the candidate by its package hash and lists the evidence a reviewer can evaluate.

**Open release finding.** The project owner must obtain an independent review of signing and key custody, restore boundaries, local operator authorization, outage choices and measured capacity. No independent reviewer has issued findings or sign-off. The present tests cannot establish operational readiness. Supported use remains private loopback testing. Public beta, deployment instructions and production credentials are withheld.
