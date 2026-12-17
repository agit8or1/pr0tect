# Beta.28 · Total signatures and managed mitigations

**Dashboard → Gateway health → Total signatures** shows the current count above the traffic cards. Select it for details. It stays independent of the traffic time range.

![Total signatures with upload scanning and a monitoring policy](gateway-evidence/beta28/signatures-with-uploads.png)

The isolated gateway above had **3,628,422 total signatures**. Its upload scanner reported 3,628,258 signatures assigned in blocking mode. A request and response monitoring policy added 164 HTTP checks. The first two subtotals split the total by mode. The second pair splits the same total by engine.

[Compare the request-only dashboard with upload scanning off](gateway-evidence/beta28/gateway-1280x720.png). This configuration had 137 eligible rules in blocking mode. No malware signatures contributed to the total.

- Each OWASP ID counts once across running HTTPS services within their configured levels, after whole-rule removals. Enabled custom path blocks and bound virtual patches count per service. Each deployed group counts once.
- A shared scanner database counts once when assigned to a running service. Malware inspection applies to eligible uploads. Review database freshness and assignments in Upload protection.
- A signature in both modes counts under blocking. Conditions, scoring and exceptions can still allow a request. A missing required worker makes the total unavailable. With no running HTTPS service, the total is zero.
- Feed records, IP ranges and unassigned templates stay separate. The number of unique attacks or CVEs prevented cannot be inferred from the total.

## Managed signatures

Open **Rules → Managed Rules** and search by CVE. Confirm product, version, root path and business impact. Test a proposal and review before monitoring. Apply the vendor fix. These exact path restrictions can also stop legitimate use. Rewritten routes, aliases and deployments under other base paths need separate review.

![Method and scope in the managed library](gateway-evidence/beta28/advisory-pack.png)

| Advisory | Scope and impact |
| --- | --- |
| [Jira CVE-2019-11581](https://confluence.atlassian.com/adminjiraserver/jira-security-advisory-2019-07-10-1047539912.html) | Four administrator contact and bulk mail paths. Disable the contact form in Jira as well. |
| [New API CVE-2026-44342](https://github.com/advisories/GHSA-26v7-h57m-gh9m) | GET on two account linking paths. Review cookie settings. POST remains available. |
| [TinyIce CVE-2026-45327](https://github.com/advisories/GHSA-p7c4-8x34-8j8f) | POST on the browser audio ingest path. Interrupts live broadcasts using that feature. |
| [DFIR-IRIS CVE-2026-41522](https://github.com/dfir-iris/iris-web/security/advisories/GHSA-3mxh-x92q-9r25) | Disables the optional GraphQL endpoint for all clients. |

The combined library has 11 templates covering nine named CVEs and two generic restrictions. A separate pinned Ed25519 development key authenticates the new pack. The one-time private signing key was discarded. Future additions require a separately reviewed key and package. This is development provenance without independent release attestation.

## Validation and recovery

The four templates passed 36 controls on signed CRS 4.31.0 during isolated testing. The native lab exercised all 11 templates on the installed engine. A separate HTTPS test verified no origin receipt for eight restricted paths, successful forwarding for adjacent paths and permitted methods, and restored access after retirement. These are synthetic checks of the restrictions. They do not verify complete protection on a vendor application.

Version 3 keeps existing assignments. Automatic promotion requires a matching pack version, so review older monitoring proposals manually. There is no new dependency or database migration. Take an encrypted snapshot before upgrading a private VM. Follow the [upgrade and recovery guide](UPDATE_CHANNELS.md). Retire new assignments before reverting and restore the matching snapshot.
