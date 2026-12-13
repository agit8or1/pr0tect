# Advisory review and earlier activity

[Project status](../README.md#development-status) · [P3 acceptance criteria](../ROADMAP.md#p3) · [Inventory evidence](INVENTORY.md#profile-fields)

The local reviewer compares local advisory snapshots with a tenant's approved service inventory and retained gateway metadata. It never changes a policy or contacts an external service.

## Supported snapshots

| Input | Evidence retained | Limits |
| --- | --- | --- |
| [CISA KEV catalog](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json) | CVE, vendor, product, title, catalog version, addition date and release time | A listing is a signal about known exploitation. It cannot determine which local build is affected. |
| [Vendor OSV](https://ossf.github.io/osv-schema/) | Identifier, aliases, modification time, withdrawal, summary, packages, version lists, ranges and vendor severity | One document or an array per named feed. Unsupported or absent evidence stays unknown. |
| [FIRST EPSS](https://www.first.org/epss/api) | CVE, date and probability from a complete JSON response | The 30-day population estimate is separate from local activity. Older scores remain visible in the evidence. |

An administrator supplies the local source, format, file and terms. The operator remains responsible for checking provenance and obtaining the snapshots. A digest identifies the exact file received. It cannot authenticate its publisher. The adapters validate a bounded subset of each format. They retain normalized fields, timestamps, SHA-256 and author, excluding raw descriptions and external references.

Manual and hourly reads use the same transaction. The hourly worker reads one selected file and rechecks the administrator's access on each pass. It stops when interrupted or access is revoked. It runs separately from interactive sessions. A generation change requires a complete file. Missing files, duplicate JSON keys, malformed snapshots, invalid counts, older revisions and inconsistent changes leave the last accepted data intact. The catalog shows the latest check, result, last successful read, source release and age of the stored revision. Rechecking identical content leaves the original receipt time unchanged.

Vendor snapshots must retain earlier identifiers and express withdrawals explicitly. Exact identifiers and transitive aliases join claims across feeds. The history preserves earlier versions and each source's statement. Conflicting version lists, ranges, backport declarations and disagreement over withdrawal are flagged. No automatic decision resolves them. A record missing from a later KEV release loses its current listing. Older releases remain available. Storage of accepted revisions grows with each change. A retention policy and publisher verification are pending.

## Interpreting the review

The reviewer selects a service and advisory ID or alias. The report separately identifies the catalog signal, local build evidence, policy mode, mitigation, investigation and patch status. The OSV adapter recognizes LOW, MEDIUM, MODERATE, HIGH and CRITICAL in `database_specific.severity`. It does not compute CVSS. The local lab uses an EPSS freshness limit of seven calendar days. Missing and stale estimates stay unknown. Conflicting current scores or labels are displayed separately from the version decision. A score refresh alone cannot extend the historical query.

A version decision requires fresh evidence from the declared inventory source for the same package and ecosystem. An explicit affected version is decisive unless the vendor record also lists the exact build as backported. The [version evaluator](../pr0tect/versions.py) supports strict [SemVer 2.0](https://semver.org/) precedence and ordered OSV intervals. An introduction includes the boundary. A fix excludes it. A last affected version includes the boundary and leaves later versions unknown. A limit leaves builds at or beyond it unknown. Unsupported package-specific and Git ranges stay unknown without an exact record. Ambiguous semantic intervals reject the import and preserve the previous revision.

The optional local OSV extension `affected[].database_specific.pr0tect_backports` accepts entries with an exact `build` and a vendor evidence `reference`. Only a verified source should supply this field. The comparison includes build metadata so a fix cannot carry over to a different distribution build. A reference can supersede a general affected range. An explicit affected build and a backport for that very build require review.

Each instance has its own decision. An affected instance remains visible alongside stale or unresolved replicas. Unaffected requires a resolved negative decision for every observed component. The report cannot establish that inventory covers every deployed instance or that a patch was installed. Earlier stored snapshots lacking range details require a fresh import of the corresponding source bytes.

Each accepted feed revision records the last local event ID in the transaction. The review examines requests retained through the latest matching vendor or KEV revision, including earlier requests from the same second. The gateway retains at most 1,000 requests per service. The review uses the approved profile revision associated with each request and checks its timestamp and seven-day freshness at the time. It excludes later requests and unrelated services. Missing revisions, absent fields, skipped inspection, recorded losses and unverified listener paths remain visible. Outages and earlier activity beyond retention can remain unknown.

A lead means a request used a service with a matching build in the recorded inventory. The available metadata cannot establish that a particular code path ran, an exploit was attempted or a system was compromised. No mitigation, patch or deployment is verified by this review.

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
