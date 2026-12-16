# Service coverage and rule testing · beta.19

## Start with one service

1. Take an encrypted VM snapshot including the private state directory and credentials. Follow [the upgrade guide](UPDATE_CHANNELS.md) on a test clone. Keep management private.
2. Open **Threat Intelligence → Sync wizard**. Review each source and the download schedule. Check progress in **Schedules**. For large catalogs allow several GiB and time for the first import. Feed failure leaves current inspection in place.
3. In **Protection Gaps**, select a terminated HTTPS service and save product, vendor and version. Enter the actual build and intended exposure. Import an SBOM when available. Verify the public route, listening address and private destination in Routing map. Exposure is a declaration.
4. Open **KEV monitoring**. The first catalog establishes a baseline. Later changes are recorded when received and shown for seven days. The catalog release timestamp alone does not create new events. Check applicable KEVs with no active path check first. Missing inventory and uncertain versions require investigation.
5. Open **Protection coverage**. One finding represents one service and CVE. Filter by status and search by product, vendor, ID or path. The counts above the results apply across inventoried services. The results respect your search and service filter. **Attack categories** separately lists WAF categories, catalog IDs, loaded IDs and static removals. A category without a mapping may have other controls.
6. Install the vendor fix. When a restriction is appropriate, open **Rule testing lab** and choose a service and signed template or proposal. The lab uses an isolated native engine with blocking enabled for the test. The positive and benign fixtures measure path behavior only. Check real application workflows before restricting access.
7. Propose a signed template, request AI assistance or document a manual check. Review the risk, exact paths, methods and intended users. Check **Approval Queue**. Monitor first. Blocking requires independent tests, observation and a healthy origin. Roll back a block to monitoring or retire the proposal. Disabling AI stops new model work. Emergency suspension also stops virtual patch evaluation.
8. **IP reputation** uses the immediate socket peer. Review the [source terms](https://www.spamhaus.org/drop/terms/) before enabling DROP in Schedules. Use **Monitor selected service** before **Block listed peers**. Refresh defaults to daily with at most one scheduled attempt per hour. Remove the assignment to stop filtering. This operates on permitted HTTPS requests before path rules and origin forwarding. It cannot see through a reverse proxy that replaces the client address. Existing country, IP, WAF and upload controls remain separate.

## Read the results

| Status | Meaning |
|---|---|
| Unknown | Product or version evidence is insufficient. Uninventoried services appear separately. |
| Uncovered | The assessed service has no active dedicated CVE path check. Generic detection may still apply. |
| Pending | A matching proposal awaits a decision and no matching path check is active. |
| Detection only | One or more current matching checks monitor traffic without denying it. |
| Partial | At least one current path restriction is configured to block. Alternate paths and other attack vectors may exist. |

Pending proposals also count in the no-active-check filter when appropriate. No entry receives full protection credit from a CVE reference, fixture or advisory. The service must be running, outside maintenance and have the same binding. Deleted, changed and suspended assignments do not contribute active checks. A template validation describes a disposable test using the default pool. Deployment validation uses the service pool. Neither proves that a vendor patch is installed.

## Sources, state and recovery

- CVE List V5 and [GitHub Advisory Database](https://github.com/github/advisory-database) reviewed entries use separate Git trees and incremental import. The latter is [CC BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md). The gateway normalizes package and version metadata and preserves attribution. GitHub advisory IDs can reference CVEs. Withdrawn records retain history. Exact versions and supported SemVer intervals participate in matching. Unsupported ecosystem ranges remain uncertain.
- NVD JSON uses checksum validation. KEV, FIRST EPSS, Enterprise ATT&CK, OSV PyPI, Debian advisories and optional DROP are separate sources. The HTTP downloader restricts destinations and rejects cross-origin redirects. Git downloads use fixed repositories. A trusted upstream, network and DNS configuration remain necessary. No arbitrary URL research or autonomous browsing is enabled.
- Intelligence SQLite schema 2 adds the KEV event journal and index. Existing catalog data and revisions remain. Initial import creates no change events. Interrupted scheduled work is marked for retry on startup. Use **Retry** after correcting connectivity or storage. If a DROP refresh fails, the last accepted index remains loaded. A missing index permits requests through subsequent controls and requires administrator attention. A stale list remains in use with a warning.
- The intelligence AI token migrates out of plaintext in control.json. Retain intelligence/provider.key with the protected application state. The key file is private to the service account. Loss of that key disables the provider. Restore it from backup or enter a replacement key. This does not protect against full host compromise. Legacy integrations are separate. Rotate any credentials exposed in older snapshots.
- Restore the matching full snapshot to downgrade. Earlier builds reject the newer feed schema. Do not edit the schema number or copy newer state into the old release.

## Acceptance report · 16 December 2026

Measurements below come from isolated test state. They do not describe the running customer gateway. No production routing or service restart was performed.

| Check | Result |
|---|---|
| Official feeds | Upgraded a copy of the existing catalog. Imported 3,408 changed CVE records in 10.64 seconds. A later incremental check brought the total to 448,769. The CISA import reached 1,850 entries with 22 additions. Rechecking did not duplicate the events. |
| GitHub advisories | 38,629 reviewed records loaded in 56.11 seconds. The next incremental check took 3.19 seconds. These include aliases of CVEs already counted. |
| EPSS | The source changed host. A cross-origin redirect was rejected during development. The updated fixed endpoint loaded 428,382 scores in 15.37 seconds. SQLite quick check and per-source counts passed. |
| Applicability | A Jenkins Project inventory for Jenkins 2.441 matched 61 affected and 77 uncertain records in this database. One affected entry was listed by CISA. Ten local correlations had a median of 20.95 ms. This is a version assessment for a test inventory. |
| Signed templates | Seven templates passed 14 positive and 48 benign path fixtures in isolated native engines. Mean Python matcher times ranged from 1.10 to 5.14 microseconds by template. Zero false positives in these fixtures gives no production rate. |
| HTTPS | The browser fixture recorded 28 passing cases. Four observations remained unscored for SSRF indicators, template syntax and XML handling. The isolated IPv4 feed test denied a loopback fixture before an origin receipt. Removing the assignment restored forwarding. A downloaded DROP file yielded 1,751 distinct ranges. |
| Uploads | ClamAV 1.5.5 loaded 3,628,258 signatures in 21.9 seconds with 1,014,180 KiB resident. Seven synthetic requests included three detections, three clean results and one unavailable scan. Origin receipts were checked independently. See [limits](BETA17.md). |
| Browser | Verified category search, inventory, coverage filters, lab results, KEV change display, IP reputation monitoring, blocking and removal, and settings. The four desktop documents fit the requested sizes. Mobile width passed at 390 pixels. |
| AI and approval | Local provider transport and deterministic model fixtures exercised structured output, two-model review, refusal paths, spend limits, credential recovery, pending approval, monitoring, automatic restrictions and rollback. Paid provider execution and live model quality were not verified. |

[Coverage search](gateway-evidence/beta19/coverage.png) · [Rule lab](gateway-evidence/beta19/rule-lab.png) · [1280 × 720](gateway-evidence/beta19/dashboard-1280x720.png) · [1366 × 768](gateway-evidence/beta19/dashboard-1366x768.png) · [1600 × 900](gateway-evidence/beta19/dashboard-1600x900.png) · [1920 × 1080](gateway-evidence/beta19/dashboard-1920x1080.png)

### Remaining work and security limits

- The rule generator selects a method within a signed template. Public risk signals are restricted to numeric values and a boolean. Model prompts exclude the advisory body, private inventory and traffic. No autonomous web research, natural-language agent, arbitrary expression generation, model-created test code or calibrated confidence scores are provided.
- No dedicated CVE check exists for most advisories. Seven signed templates include five CVE mappings. Generic CRS rules and malware signatures stay separate. The coverage matrix does not prove complete blocking or identify every unaffected service. No new exploit-specific signatures were added in this release.
- The lab exercises one selected rule or the signed pack. It does not batch every deployed policy by category, compare every release, measure production false positives or prove complete workflow safety. It uses subprocess limits under the gateway account, without independent OS sandboxing.
- Dedicated CERT and emerging research connectors, authenticated host inventory, broader ecosystem version support, dedicated API, DNS reputation, YARA, Sigma and Suricata engines, quarantine and arbitrary upload sizes remain outside this build. Existing NVD, OSV, Debian and ATT&CK feeds were not all reimported during this run.
- Internal alerts cover selected gaps and updates. Full email routing, per-event webhook delivery, immutable audit, signing of every administrator or AI proposal and comprehensive integration secret encryption remain open. Application distribution still relies on GitHub and pinned hashes. Validate outbound access, provider terms, backup access and service privileges independently.
- No production throughput, high availability, native Windows client compatibility or complete production readiness is established by these results.

### Automated regression result

The full Python suite ran 546 distinct tests across three shards with the real upload database enabled. 537 passed, nine optional tests were skipped and none failed. Skips covered six opt-in application and protocol labs, the Docker host, ISO provider and disposable system service installation. Coverage included permission boundaries, service isolation, failed policy writes, invalid feed recovery, changed service bindings, native validation and rollback. The separate browser checks passed. Use the project test environment with PYTHONPATH set to the checkout and scripts directory, run unittest discovery under scripts, then run scripts/check_gateway_ops.py and scripts/check_settings_ui.py on an isolated checkout. See [the scanner guide](BETA17.md) for optional native database settings.
