# Advisory review and earlier activity

[Project status](../README.md#development-status) · [P3 acceptance criteria](../ROADMAP.md#p3) · [Inventory evidence](INVENTORY.md#profile-fields)

The local reviewer compares local advisory snapshots with a tenant's approved service inventory and retained gateway metadata. It never changes a policy or contacts an external service.

## Supported snapshots

| Input | Evidence retained | Limits |
| --- | --- | --- |
| [CISA KEV catalog](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json) | CVE, vendor, product, title, catalog version, addition date and release time | A listing is a signal about known exploitation. It cannot determine which local build is affected. |
| [Vendor OSV](https://ossf.github.io/osv-schema/) | Identifier, aliases, modification time, withdrawal, summary, packages, version lists, ranges and vendor severity | One document or an array per named feed. Unsupported or absent evidence stays unknown. |
| [FIRST EPSS](https://www.first.org/epss/api) | CVE, date and probability from a complete JSON response | The 30-day population estimate is separate from local activity. Older scores remain visible in the evidence. |

[Signed offline channels](OFFLINE.md) add a pinned root, an authorized issuer, explicit approval and cumulative recalls for all three adapters. An expired signed EPSS file cannot supply a fresh probability. A recall removes the snapshot from the live catalog and retains its history.

For manual sources an administrator supplies the local source, format, file and terms. The operator remains responsible for checking provenance and obtaining the snapshots. A digest identifies the exact file received. It cannot authenticate its publisher. The adapters validate a bounded subset of each format. They retain normalized fields, timestamps, SHA-256 and author, excluding raw descriptions and external references.

Manual and hourly reads use the same transaction. The hourly worker reads one selected file and rechecks the administrator's access on each pass. It stops when interrupted or access is revoked. It runs separately from interactive sessions. A generation change requires a complete file. Missing files, duplicate JSON keys, malformed snapshots, invalid counts, older revisions and inconsistent changes leave the last accepted data intact. The catalog shows the latest check, result, last successful read, source release and age of the stored revision. Rechecking identical content leaves the original receipt time unchanged.

Vendor snapshots must retain earlier identifiers and express withdrawals explicitly. Exact identifiers and transitive aliases join claims across feeds. The history preserves earlier versions and each source's statement. Conflicting version lists, ranges, backport declarations and disagreement over withdrawal are flagged. No automatic decision resolves them. A record missing from a later KEV release loses its current listing. Older releases remain available. Storage of accepted revisions grows with each change. A retention policy is pending. Manual sources rely on the operator for publisher verification.

## Interpreting the review

The reviewer selects a service and advisory ID or alias. The report separately identifies the catalog signal, local build evidence, policy mode, mitigation, investigation and patch status. The OSV adapter recognizes LOW, MEDIUM, MODERATE, HIGH and CRITICAL in `database_specific.severity`. It does not compute CVSS. The local lab uses an EPSS freshness limit of seven calendar days. Missing and stale estimates stay unknown. Conflicting current scores or labels are displayed separately from the version decision. A score refresh alone cannot extend the historical query.

A version decision requires fresh evidence from the declared inventory source for the same package and ecosystem. An explicit affected version is decisive unless the vendor record also lists the exact build as backported. The [version evaluator](../pr0tect/versions.py) supports strict [SemVer 2.0](https://semver.org/) precedence and ordered OSV intervals. An introduction includes the boundary. A fix excludes it. A last affected version includes the boundary and leaves later versions unknown. A limit leaves builds at or beyond it unknown. Unsupported package-specific and Git ranges stay unknown without an exact record. Ambiguous semantic intervals reject the import and preserve the previous revision.

The optional local OSV extension `affected[].database_specific.pr0tect_backports` accepts entries with an exact `build` and a vendor evidence `reference`. Only a verified source should supply this field. The comparison includes build metadata so a fix cannot carry over to a different distribution build. A reference can supersede a general affected range. An explicit affected build and a backport for that very build require review.

Each instance has its own decision. An affected instance remains visible alongside stale or unresolved replicas. Unaffected requires a resolved negative decision for every observed component. The report cannot establish that inventory covers every deployed instance or that a patch was installed. Earlier stored snapshots lacking range details require a fresh import of the corresponding source bytes.

Each accepted feed revision records the last local event ID in the transaction. The review examines requests retained through the latest matching vendor or KEV revision, including earlier requests from the same second. The gateway retains at most 1,000 requests per service. The review uses the approved profile revision associated with each request and checks its timestamp and seven-day freshness at the time. It excludes later requests and unrelated services. Missing revisions, absent fields, skipped inspection, recorded losses and unverified listener paths remain visible. Outages and earlier activity beyond retention can remain unknown.

A lead means a request used a service with a matching build in the recorded inventory. The available metadata cannot establish that a particular code path ran, an exploit was attempted or a system was compromised. No mitigation, patch or deployment is verified by this review.

## Historical evidence

An optional UTC window includes the start and excludes the end. An operator can record a known collection outage, missing inventory interval, retention gap or write failure. The [review](../pr0tect/exposure.py) lists the requested and retained intervals, first and last qualifying observations, unavailable fields and up to 100 overlapping gap records. It counts requests on affected, unaffected and unresolved builds separately. A review that requires a discarded body, query, client address or header cannot qualify a lead from the retained metadata. No attempt is made to reconstruct missing content.

An administrator can [preserve a review](../pr0tect/reviews.py). The stored result is bound to the tenant, service, source revisions, profile, policy and evidence. Repeating the same review returns the stored record. Later changes, including withdrawals, leave the earlier result available. A workspace authentication tag is checked on read. It protects integrity within the trusted workspace. It is not a portable signature. Viewers can read and export authenticated reviews to a disconnected HTML file. The output is private to the local OS owner, and an existing file cannot be overwritten. The exported HTML can contain internal hostnames and package details. Keep it private.

## Listener coverage

The [coverage evaluator](../pr0tect/coverage.py) binds each check to its tenant, service, advisory, approved inventory and policy revision and digest. The declared scope is the set of listeners in that inventory. A complete result requires a fresh, successful inspection and enforcement check on each listener. A direct route is unavailable. Unknown routes, missing or expired checks, monitor mode and skipped inspection remain unverified. Some successful paths alongside any unresolved ones yield partial coverage. Checks expire after ten minutes. The default gateway accepts monitor policies. The [separate signed trial](TRIAL.md) verifies one loopback path and preserves unknown paths. Complete coverage here uses projected evidence.

The decision panel and report show separate timestamps and reasons for version status, policy mode, mitigation, investigation and patch verification. A vendor backport can change the version status while the investigation stays open and the actual patch remains unverified.

## Recorded local checks

The December 13, 2026 disposable Atlas run used [fictional KEV](../examples/atlas-kev.json) and [fictional vendor](../examples/atlas-osv.json) documents. The invented CVE is unrelated to any real product. The snapshot included 134 dashboard requests and six gateway workflow checks.

| Observation | Result |
| --- | --- |
| Retained requests before import | 140 |
| Requests on a listed build with complete metadata | 124 |
| Incomplete inspection | 16 |
| Additional listener paths without verification | 1 |
| Confirmed compromise | Undetermined |

The [tests](../scripts/test_advisories.py) check role and tenant boundaries, rejected updates, retry, revocation, alias conflicts, withdrawals and revision history. A version change separates two earlier leads from a newer build. A later request in the same service and another service's traffic are excluded. The dashboard opens the first observation and source evidence without any live reporting.

## Web server evidence

The [December 13 server run](https://github.com/agit8or1/pr0tect/actions/runs/49168803074) used real HTTPS requests from the six compatibility workflows. The [lab](../scripts/server_lab/check.py) supplied fictional vendor, catalog and EPSS records from memory after capturing the requests. Each server ran a separate tenant workspace. No server was assessed against a real CVE.

| Server | Web workflows | Earlier leads | Incomplete inspection | Unverified listeners |
| --- | ---: | ---: | ---: | ---: |
| [IIS 10.0](https://github.com/agit8or1/pr0tect/actions/runs/49168803074/job/151254506867) | 6/6 | 2 | 4 | 1 |
| [Apache 2.4.58](https://github.com/agit8or1/pr0tect/actions/runs/49168803074/job/151254506836) | 6/6 | 2 | 4 | 1 |
| [Nginx 1.24.0](https://github.com/agit8or1/pr0tect/actions/runs/49168803074/job/151254506900) | 6/6 | 2 | 4 | 1 |

Only the redirect and JSON routes were in scope for metadata matching. The original build matched an explicit list. The next build matched a semantic range. A distribution build with an exact backport changed to unaffected, preserving both earlier leads. A vendor withdrawal moved the current status to unknown. The original authenticated review survived the withdrawal. Saving the same result twice produced only one record.

These runs also verified independent severity, likelihood and catalog listing, the monitor-only policy and unverified patch and mitigation status. Hourly scheduling, disagreements across independent publishers and actual enforcement remained outside this server exercise.

## Phase 3 acceptance

On December 13, the [acceptance workflow](https://github.com/agit8or1/pr0tect/actions/runs/49171509481) exercised the [same review](../scripts/server_lab/phase3.py) on all three servers with disposable SQLite workspaces. The six requests per server were real loopback HTTPS workflows. Publishers, inventory gaps and enforcement evidence were fictional.

| Target | Hourly recovery | Conflicts and history | Coverage outcomes | Earlier leads | Inventory gap |
| --- | --- | --- | --- | ---: | ---: |
| [IIS](https://github.com/agit8or1/pr0tect/actions/runs/49171509481/job/151263159040) | Pass | Pass | 4/4 | 2 | 20 min |
| [Apache](https://github.com/agit8or1/pr0tect/actions/runs/49171509481/job/151263159022) | Pass | Pass | 4/4 | 2 | 20 min |
| [Nginx](https://github.com/agit8or1/pr0tect/actions/runs/49171509481/job/151263158694) | Pass | Pass | 4/4 | 2 | 20 min |

The manual read and four worker passes used a temporary file. An accelerated clock checked each requested 3,600 second delay. A broken update left the last accepted snapshot readable at age 3,600 seconds. A corrected file restored freshness. A mirror introduced a conflicting build claim, then withdrew it without aliases. The catalog preserved the earlier claim and grouped the full history under one identifier.

The evaluator projected complete, partial, unavailable and unverified coverage on copies of the captured service scope. An alternate route, missing check, direct path, skipped inspection, ten-minute-old evidence and expired policy all prevented a complete verdict. The active service remained unverified in monitor mode. A saved assessment identified two earlier leads and the missing inventory interval. Compromise remains undetermined. This closes the implementation and validation criteria for P3. Operator approval and field use remain separate.
