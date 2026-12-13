# Advisory review and earlier activity

[Project status](../README.md#development-status) · [P3 acceptance criteria](../ROADMAP.md#p3) · [Inventory evidence](INVENTORY.md#profile-fields)

The first P3 implementation compares local advisory snapshots with a tenant's approved service inventory and retained gateway metadata. It never changes a policy or contacts an external service.

## Two input formats

| Input | Evidence retained | Limits |
| --- | --- | --- |
| [CISA KEV catalog](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json) | CVE, vendor, product, title, catalog version, addition date and release time | A listing is a signal about known exploitation. It cannot determine which local build is affected. |
| [Vendor OSV](https://ossf.github.io/osv-schema/) | Identifier, aliases, modification time, withdrawal, summary, packages and explicit version lists | One document or an array per named feed. Ranges are flagged for review. Unsupported or absent evidence stays unknown. |

An administrator supplies the local source, format, file and terms. The operator remains responsible for checking provenance and obtaining the snapshots. A digest identifies the exact file received. It cannot authenticate its publisher. The adapters validate a bounded subset of each format. They retain normalized fields, timestamps, SHA-256 and author, excluding raw descriptions and external references.

Manual and hourly reads use the same transaction. The hourly worker reads one selected file and rechecks the administrator's access on each pass. It stops when interrupted or access is revoked. It runs separately from interactive sessions. A generation change requires a complete file. Missing files, duplicate JSON keys, malformed snapshots, invalid counts, older revisions and inconsistent changes leave the last accepted data intact. The catalog shows the latest check, result, last successful read, source release and age of the stored revision. Rechecking identical content leaves the original receipt time unchanged.

Vendor snapshots must retain earlier identifiers and express withdrawals explicitly. Exact identifiers and transitive aliases join claims across feeds. The history preserves earlier versions and each source's statement. Conflicting explicit version lists and disagreement over withdrawal are flagged. No automatic decision resolves them. A record missing from a later KEV release loses its current listing. Older releases remain available. Storage of accepted revisions grows with each change. A retention policy and publisher verification are pending.

## Interpreting the review

The reviewer selects a service and advisory ID or alias. The report separately identifies the catalog signal, local build evidence, policy mode, mitigation, investigation and patch status. Severity and likelihood stay unknown here. An exact match needs a fresh observation from the declared source with the same ecosystem, package and explicitly listed build. A product name alone is insufficient. Range evaluation, vendor backports and verified unaffected decisions remain open.

Each accepted feed revision records the last local event ID in the transaction. The review examines requests retained through the latest matching source revision, including earlier requests from the same second. The gateway retains at most 1,000 requests per service. The review uses the approved profile revision associated with each request and checks its timestamp and seven-day freshness at the time. It excludes later requests and unrelated services. Missing revisions, absent fields, skipped inspection, recorded losses and unverified listener paths remain visible. Outages and earlier activity beyond retention can remain unknown.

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
