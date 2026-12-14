# Local service inventory

[Overview](../README.md) · [P1 acceptance criteria](../ROADMAP.md#p1) · [Security](../SECURITY.md)

The inventory records a service owner's evidence about an application. Four fictional profiles cover an alternate route, conflicting builds, stale records and missing ownership. The report uses self-contained HTML and excludes credentials.

## Access and revisions

Use the [service wizard](SERVICE_WIZARD.md) for a guided HTTPS check and atomic first save. Use the file importer for drafts or later revisions.

The workspace belongs to one tenant and opens no network listener. Each administrator login consumes a 30-second authenticator code. Five failed attempts lock the account for a minute. Viewers can read service and policy records. Only an administrator can submit changes or queue reviews.

Profile approval binds the reviewed input to a SHA-256 digest. Each policy or profile revision records its author, reason, predecessor and UTC timestamp. An outdated revision cannot replace a newer one. Corrections append a new revision. Legacy workspaces require enrollment by the OS owner.

A queued review is bound to the submitting operator, service, tenant and profile revision. Execution rechecks permissions, refuses obsolete work and records a per-tenant HMAC over a scoped, timestamped result. The cache preserves historical review findings. Use `show` for current freshness. These tags only authenticate cached reviews within this installation. Policy bundle publication is a separate milestone.

A direct route takes precedence in the report. “None reported” means each declared listener had a check note and was marked as passing through the gateway. Other paths could exist. The [policy example](../examples/portal-policy.json) accepts only monitor mode and literal paths. Promotion remains disabled.

## Profile fields

| Field | Meaning |
| --- | --- |
| `tenant`, `service` | Required identifiers. Start with a lowercase ASCII letter or digit. Use up to 63 lowercase letters, digits, underscores or hyphens. |
| `owner`, `hostname`, `upstream`, `product`, `version_source`, `reviewed_on` | Omit unknown facts to save a draft. Use a DNS name or IP for the hostname, an HTTP(S) origin without credentials or a path for the upstream, a source identifier and a UTC review date in YYYY-MM-DD format. |
| `mode` | Defaults to `monitor`. Every other mode is rejected. No traffic flows through this program. |
| `listeners` | Each entry records `scope` (public or private), `host`, `port`, `via` (gateway, direct or unknown) and an optional `check` note. A missing note leaves a review finding. |
| `observations` | One current snapshot per `instance`, `component` and `source` identifier. Include `product`, `build` and UTC `observed_at` in YYYY-MM-DDTHH:MM:SSZ format. For [advisory review](ADVISORIES.md), supply the optional `ecosystem` and `package` together. Keep each source's evidence when they disagree. |

The importer rejects unknown fields, duplicate keys, invalid values, future dates and profiles over 128 KiB. Each list is limited to 128 entries. Text fields are limited to 256 printable characters. Enter only intentionally selected facts from approved lab snapshots. Approval attests to the reviewed input. External source authenticity must be checked by the operator. The seven-day freshness window is an initial lab setting. The review compares products and builds within each instance and component. It flags missing declared sources and disagreements without choosing a winner.

## Operating limits

Use the separate [client report](CUSTOMERS.md#client-report) for a summary with fewer identifying fields. It still includes customer and service identifiers. The technical report below retains more detailed operating information.

- The OS owner of the private workspace is trusted. Role checks apply to CLI operations. Do not give viewers shell or file access as that owner. For mutually untrusted operators use separate OS accounts and supervised lab sessions. There is no remote management endpoint.
- SQLite contains password verifiers, authenticator seeds, the review key and service data. Protect the entire directory, backups and terminal. There is no automated MFA recovery. Use separate factors for each workspace.
- Reports include service details, author and reason. Omit secrets from free text. Keep exports private. Existing output files are never overwritten.

## Automated check record

The December 13, 2026 Linux run used Python 3.12.16 and SQLite 3.53.1.

The [inventory tests](../scripts/test_inventory.py) cover draft records, conflicting builds, stale evidence, private storage, failure atomicity and simultaneous writes. The [access tests](../scripts/test_access.py) cover MFA, replay, lockout, revocation, policy history, changed approvals, v1 migration and overlapping service and job IDs across two tenants. The second operator is an automated viewer fixture. Independent review remains pending.


## Linux acceptance

The [inventory and certificate exercise](../scripts/inventory_lab.py) ran on December 13, 2026 in two temporary workspaces on Linux, using the [worker recovery build](https://github.com/agit8or1/pr0tect/commit/5063127df4a9af758986c6839c6a0462980e642c). All operators, routes, configuration snapshots and trust roots were synthetic.

| Criteria | Observed result |
| --- | --- |
| P1-01, P1-02, P1-08 | A draft flagged its missing owner. The stored profile separated public and private routes and reported the documented direct path. An eight-day-old configuration with a different build triggered both findings. The next approved revision reconciled both sources and recorded the checked gateway path. |
| P1-03, P1-04 | Missing and reused second factors were refused. A viewer could read the current service policy history by revision. Changes, promotion and a review job were refused. Reopening the workspace preserved the author, reason and predecessor for both revisions. An outdated edit failed. |
| P1-06, P1-07 | No listening socket was open in the new supervisor. The two later listeners were the loopback origin and monitor gateway. Both tenants used the same service name. Wrong or missing scope, an operator from another workspace, a foreign review and a copied signed cache entry were rejected. Each export contained only its own service details. |
| P1-05, P1-09 | Removing the disposable issuer caused renewal to fail, raised an event and left the valid certificate available for a new handshake. A lab leaf with four days remaining triggered an expiry event and automatic reissuance. A fresh connection verified the new fingerprint. Both existing HTTP/2 sessions continued. All six exchanges were logged, with no keys in the inspected events, status output or report. |

This exercise covers the local Linux monitor and reviewed metadata. Owner attestations about private routes still require independent verification in a deployment. No public service or external certificate authority participated.
