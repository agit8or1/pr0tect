# Beta.22 · Reading the dashboard

These are browser screenshots from the managed gateway with an isolated HTTPS origin and synthetic requests. The dashboard uses a synchronized advisory snapshot. Counts describe this test run only.

![Gateway dashboard with in-policy rules and empty service inventory](gateway-evidence/beta22/gateway-1366x768.png)

[1280 × 720](gateway-evidence/beta22/gateway-1280x720.png) · [1600 × 900](gateway-evidence/beta22/gateway-1600x900.png) · [1920 × 1080](gateway-evidence/beta22/gateway-1920x1080.png) · [Light theme](gateway-evidence/beta22/gateway-light.png)

## How many checks apply?

Choose **In policy** to see attack rules by blocking and monitoring assignment. The dashboard counts a rule ID once across ready workers serving running HTTPS routes. If a rule is within level in both modes, it appears in the blocking group. Missing workers are called out separately. Stopped or paused routes contribute no checks.

| In the screenshot | What the number measures |
| --- | --- |
| 448,769 CVEs and 1,850 known exploited vulnerabilities | Local advisory records from the test snapshot. These figures describe the database. |
| 536 loaded IDs | Worker inventory including setup. Of 528 conditional rules, 227 had attack tags. |
| 137 attack rules within policy | Distinct attack-tagged IDs within the test service’s configured level after explicit removals. Scope, conditions and anomaly scoring still matter. |
| 0 CVEs with patches | No service-bound CVE patch was monitoring or blocking. The counter deduplicates assigned CVEs and excludes suspended or detached checks. |
| 0 service findings and 0 of 1 inventoried | No service was assessed. Open **Coverage → Service inventory** and enter the product and version. |

Zero service findings can also follow a completed assessment with no matches. If inventory exists but analysis is incomplete, the dashboard reports pending analysis or a missing sync. A failed measurement does not prove the service is safe. Open **Traffic** for observed matches and decisions.

## Browser walkthrough

- [Review the route map](gateway-evidence/beta22/routing.png) and [check a proposed HTTPS service](gateway-evidence/beta22/service-guide.png).
- [Search a synchronized CVE](gateway-evidence/beta22/cve-search.png) and [inspect a signed ruleset](gateway-evidence/beta22/signed-policy.png). These are separate test steps. The CVE search uses a snapshot that includes NVD. The signed CRS 4.31.0 test showed 159 rules within level 1 and 292 loaded attack-tagged rules before rollback to CRS 3.3.5-2.

## Verification and recovery

On the isolated VM, 543 of 552 regression tests passed, nine optional environment tests were skipped and none failed. The separate Playwright checks exercised the settings page, managed gateway, signed update and rollback. The static overview passed five widths from 320 to 1920 pixels in both themes. See scripts/check_overview.py and scripts/check_gateway_ops.py. For the optional dashboard capture set PR0TECT_CAPTURE_FEEDS to a disposable schema version 2 feed directory. The optional PR0TECT_TEST_FEEDS snapshot used for CVE detail verification must also contain NVD.

No new database migration or enforcement change from beta.21. Back up the private VM, follow the [update and rollback guide](UPDATE_CHANNELS.md) and verify policy assignments and origin receipts after the maintenance window. No production readiness claim is made.
