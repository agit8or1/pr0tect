# Beta.21 service rule coverage

From **Dashboard → What gets checked?**, find a running HTTPS service and choose **Inspect**. You can also open **Attack-tagged rules** and select the service. [Service report](gateway-evidence/beta21/service-checks.png) · [Policy filters](gateway-evidence/beta21/service-policy.png)

## Reading the numbers

The dashboard counts unique IDs accepted by ready workers. Installed files, loaded conditional rules, attack tags, CVE references and observed matches answer different questions. A single rule may match multiple attack variants. The gateway cannot count every threat a rule might stop.

The isolated test service used ModSecurity 3.0.12 and OWASP CRS 3.3.5-2 with request inspection at paranoia level 1. Its workers accepted 536 IDs including setup. Of 528 conditional rules, 227 had attack tags. Playwright opened each group and compared the displayed rows against the backend report.

| Attack-tagged rules | Count | Interpretation |
| --- | ---: | --- |
| Within level | 137 | The level permits evaluation. Conditions and scoped exceptions still apply. |
| Above level | 76 | The rule requires a higher configured level. Test legitimate traffic before increasing sensitivity. |
| Level unknown | 14 | Metadata is insufficient to classify the rule by level. |
| Removed | 0 | No attack-tagged ID was explicitly removed on this worker. |

Each ID appears in one group, with removals taking precedence. The buttons reset text search. Search within a group by rule ID, description, file, category, severity or CVE. Groups describe policy eligibility. A match also does not establish a block. Use **Traffic → Traffic log** to inspect the actual decision.

## Service history

Choose one HTTPS service to scope category totals, rule assignments, scoped exceptions and retained matches. The gateway counts one match per rule ID per retained request for the current service instance and CRS package. Recreating a service can change its instance. Earlier activity remains in the combined historical view while retained. Paused and stopped routes have no current assignment. When all routes stop, the default worker inventory remains available for inspection.

## Evidence and recovery

[1280 × 720](gateway-evidence/beta21/dashboard-1280x720.png) · [1366 × 768](gateway-evidence/beta21/dashboard-1366x768.png) · [1600 × 900](gateway-evidence/beta21/dashboard-1600x900.png) · [1920 × 1080](gateway-evidence/beta21/dashboard-1920x1080.png)

The isolated HTTPS run recorded 20 expected denials without origin receipts and eight expected forwards with receipts. Four unscored probes reached the origin (SSRF indicator, template syntax, XML parser and XML declaration). No protection is inferred for those probes. Median elapsed time across 32 requests was 50.95 ms on this VM, including the local test path. This is a functional check, not a capacity benchmark.

No database or inspection configuration change is required from beta.20. Take a private VM snapshot before upgrading. Follow the [update and rollback guide](UPDATE_CHANNELS.md) and verify service health and policy assignments after restart.

## Signed ruleset comparison

The gateway software and OWASP signatures have separate updates. To test the ruleset on a private clone, use **Check & update signatures** on the dashboard, review the verified candidate and approve it only after checking your services. Review the level breakdown again and run application regression checks. Use **Rules → Rulesets** to roll back if needed.

[CRS 4.31.0 service policy](gateway-evidence/beta21/signed-policy.png) on the same request-only fixture showed 468 accepted IDs, 464 conditional rules and 292 attack-tagged rules. The breakdown was 159 at level 1, 84 at level 2, 34 at level 3, nine at level 4 and six with unspecified level. No IDs were removed. The browser checked the 159 within-level rows against the service manifest. It then rolled back to CRS 3.3.5-2. The gateway software update alone leaves the selected ruleset in place.

Regression suite on December 16, 2026 — 549 unique tests, 540 passed, nine optional environment checks skipped and zero failures. The settings browser script and managed gateway browser runs with and without signed ruleset activation passed separately. No production traffic or live gateway restart was involved.
