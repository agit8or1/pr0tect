# Customer reports and policy templates

[MSP roadmap](../ROADMAP.md#f4) · [Inventory](INVENTORY.md) · [Temporary controls](TRAFFIC.md) · [Tests](../scripts/test_customer.py)

Both features operate on one authenticated workspace. The local dashboard uses synthetic Atlas records. The persistent workspace exposes the same reporting and preview logic to administrators through the CLI. Neither feature sends reports, connects to a customer network or changes a running policy.

## Client report

The [report builder](../pr0tect/client_report.py) reads the entire customer inventory in one database snapshot. The administrator can save a printable, self-contained HTML report or a JSON summary with the same findings. The dashboard keeps its time-stamped snapshot until refresh. The CLI operation `client-report` creates a new private file and refuses an existing destination.

| Section | What the customer sees |
| --- | --- |
| Exposure | Public services, services with a declared direct path, and public, direct and unchecked listener counts per service. One service can have several routes. |
| Gaps | Missing policies, incomplete inventory, unverified routes, stale build evidence and package identities lacking vendor records. |
| Update findings | An affected service and advisory pair counts once even if multiple sources reference it. Uncertain results remain separate. The first 100 identifiers in each category appear for a service with the full counts. |
| Temporary controls | Stored monitor and enforcement trials, exceptions, preapproved restrictions, lockdowns, pauses and pending triggers. Expired entries are omitted. A service stop with no deadline requires manual release. |
| Certificates | The latest inventory entry per certificate label counts once. Expired, future-dated and expiring certificates within 30 days need review. An empty register is marked untracked. |

Vendor matches use the approved package, ecosystem and build observations and the same [version decisions](../pr0tect/versions.py) as advisory review. An affected instance and an uncertain replica can place one advisory in both lists. The report flags failed vendor refreshes or a last successful vendor check older than seven days. It keeps the last available findings visible. Feed age measures the local check. Vendor completeness remains unknown. A listed build calls for patch review. Patch installation, exploitation and production protection require additional evidence.

The report verifies the latest authenticated traffic and trial records. It reads deadlines without starting a controller or mutating state. A saved decision does not confirm that a gateway is online or that a publisher still trusts a particular bundle.

**Review before sharing.** The report includes customer and service identifiers, revision numbers, advisory identifiers, counts and deadlines. It excludes hostnames, upstream addresses, operator names, request values, source tags, field names from custom rules, free-text notes and certificate fingerprints. Treat local exports as private. The separate technical inventory report and request log contain more detail.

## Policy template preview

The [preview engine](../pr0tect/templates.py) models an ordered rollout for up to 64 distinct services in up to 16 groups. The active service policy supplies unchanged settings. The template establishes defaults for selected fields. Customer overrides replace those defaults. A service override has the final say. Every layer must pass validation even if a later layer would replace a bad value.

The live dashboard has a form for comparing upload limits and can save a reusable plan or a separate review. A plan file can also cover allowed methods, media types and inspection limits on existing literal routes. The `template-preview` operation evaluates a plan in a persistent workspace.

In this example the first group inherits the customer's 32 KiB limit. The second group has a service override of 8 KiB. The service identifiers and revisions are fictional.

```json
{
  "version": 1,
  "tenant": "atlas",
  "name": "portal-limits",
  "template": {"/publish": {"max_bytes": 65536}},
  "overrides": {"/publish": {"max_bytes": 32768}},
  "waves": [
    [{"service": "portal", "profile_revision": 1, "policy_revision": 1}],
    [{"service": "orders", "profile_revision": 1, "policy_revision": 1,
      "overrides": {"/publish": {"max_bytes": 8192}}}]
  ]
}
```

Each service shows its current settings, inherited values, customer overrides, final proposal and the winning layer. The review includes policy digests and a fingerprint of the plan and comparison. The fingerprint identifies the preview only. Nothing is queued or deployed. The plan can contain private route names and should remain with the operator.

The 128 KiB input limit applies to the entire UTF-8 JSON plan. Supported fields are `methods`, `content_types`, `max_bytes` and `inspection_bytes`. Unknown services, repeated targets, tenant mismatches, missing routes, unapproved profiles, stale revisions and invalid settings stop the entire preview. Source controls, rate budgets and custom rules are preserved.

## Lab verification

On December 14, 2026, the [automated workspace checks](../scripts/test_customer.py) and local browser exercise used synthetic records on Linux.

| Check | Observed result |
| --- | --- |
| Separate customers | Two independently authenticated workspaces used the same service ID. Only the customer with a matching vendor record had an update finding. Cross-customer plans and viewer requests failed. |
| Trial and pause evidence | Three recorded controls fell to one after advancing the reporting clock past the exception and restriction deadlines. The report changed no stored state. Altered traffic or trial records stopped export. |
| Two rollout groups | The first service inherited the customer's limit and the second kept its service override. Both active revisions were unchanged. Changes to a profile or policy invalidated the existing plan. |
| Dashboard and local files | Desktop and 390-pixel layouts passed. The operator saved and reopened a plan, downloaded its review, exported HTML and JSON, and checked the printable report in Chromium. |

Delegated multi-site access, automated rollout and external integrations remain open.

## Delegated site reviews

The [local broker](../pr0tect/site_access.py) accepts an authenticated administrator's workspace. A service belongs to a single site in that workspace. The first grant establishes the mapping. Verify the site before creating it. The broker is an in-process API for trusted operators. Delegates must never receive the administrator's database connection, filesystem access or access to the broker object itself.

A technician grant can queue a review and export only its own completed result. A distinct service account with a reviewer grant can finish a queued review for the same site and service. The broker rechecks both grants, issuer status and profile revision. Grants expire after five minutes by default and can be revoked by ID. The random bearer secret is returned once and omitted from display, exports and audit events. Keep it private. The workspace stores a keyed verifier. Site reviews have no deployment or configuration privileges.

The exported summary contains only scope, revision, job ID, review time, counts and bypass status. Its stored signature binds the result to the requester, service, site and workspace. The local administrator can inspect grant, queue, completion, export and revocation events.

### Two-customer acceptance

On December 14 the [isolation tests](../scripts/test_site_access.py) used independent Atlas and Harbor databases with matching East and West sites, service names, technician names, reviewer names and intentionally colliding job IDs. Each site produced its own review and audit sequence. Cross-customer access, wrong-site requests, role substitution, stale revision, expired and revoked grants, altered secrets, duplicate completion, another technician's export and tampered results were rejected. Tests inspected summaries and audits for secret leakage. No shared management endpoint or remote agent was enabled.
