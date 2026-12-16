# What gets checked?

Choose **Gateway health → What gets checked?** for a snapshot of each service. Close and reopen it to refresh. The dashboard updates automatically. The time range applies to retained matches. Current configuration and worker readiness describe the time the snapshot was taken.

## Understanding the counts

| Dashboard measurement | What it tells you |
|---|---|
| OWASP CRS inventory | Unique IDs in installed configuration, including setup and response files even when response inspection is off. |
| Loaded IDs | Distinct IDs accepted by ready workers, including setup actions. A shared worker pair contributes each ID once. |
| Attack-tagged rules | Conditional rules with at least one attack tag, shown over all loaded conditional rules. The denominator includes control logic. A rule can have several categories. |
| HTTPS with WAF | Running HTTPS services with a ready worker pair, divided by configured HTTPS services. This includes monitoring. Verify mode, routing and origin health separately. |
| Path checks | Enabled service-specific path rules and deployed virtual patches, including monitoring. Each grouped patch counts once per assignment. |
| Malware signatures | Count reported by a ready upload scanner. Check the number of running services assigned. [Upload limits and setup](BETA17.md) apply. |
| Distinct rules matched | Unique attack-tagged IDs seen in retained records for the current service instance and matching CRS version within the selected window. A request can match multiple IDs. |

If no HTTPS service is running, the default worker inventory describes capacity only. A stopped listener, unavailable worker or changed assignment cannot confirm inspection. For network passthrough, the gateway cannot inspect the encrypted application payload.

## Measured example

In an isolated default request worker with Ubuntu CRS 3.3.5-2, 536 loaded IDs included 528 conditional rules and eight actions. Of the 528 rules, 227 carried attack tags. Their level distribution was 137 at PL1, 50 at PL2, 19 at PL3, seven at PL4 and 14 without an explicit level. Level totals exclude static removals. Higher levels increase sensitivity and can flag more legitimate traffic. Test them in monitoring mode first.

A rule can cover many attack variants. Several rules can also match the same threat. Scoped exclusions, phase, incoming content and runtime decisions determine which checks run. ModSecurity does not provide an exact count of unique threats checked per request. CVE records describe software vulnerabilities. Review applicable findings against the actual service inventory and use vendor patches or approved mitigations. Keep malware, OWASP and vulnerability counts separate.

## Upgrade and rollback

Follow the [upgrade guide](UPDATE_CHANNELS.md). No migration, higher paranoia level, feed download or scanner activation is part of this release. Check the service detail against the assigned policy after the upgrade. Restore the encrypted pre-upgrade snapshot for rollback.

## Browser evidence

These screenshots show an isolated test service with controlled traffic. No test records are installed in the live dashboard.

[Service report](gateway-evidence/beta18/service-checks.png) · [1280 × 720](gateway-evidence/beta18/dashboard-1280x720.png) · [1366 × 768](gateway-evidence/beta18/dashboard-1366x768.png) · [1600 × 900](gateway-evidence/beta18/dashboard-1600x900.png) · [1920 × 1080](gateway-evidence/beta18/dashboard-1920x1080.png)

Chromium verified desktop document dimensions, mobile width, the empty installation, monitoring and blocking policies, response inspection and counts against the worker manifests. A second run used retained CVE, KEV, NVD and EPSS data. In the isolated HTTPS traffic matrix 28 cases passed and four observations were unscored. The settings browser test passed.

The full suite covered 539 distinct tests with the native upload database enabled. After reruns, 530 passed and nine optional lab tests were skipped. Early checks detected stale application and installer pins during packaging. The container checks passed after inventory regeneration. The appliance suite passed with one optional ISO test skipped after updating the installer reference in the guide.
