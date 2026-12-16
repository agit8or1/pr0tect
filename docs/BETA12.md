# Live feed status and CVE checks

The beta.12 application revision is `1898ddc27289`. Back up the complete test VM before [upgrading](UPDATE_CHANNELS.md). A gateway restart closes connections. Let any large feed import finish before restarting where practical.

## Follow a sync

Open **Threat Intelligence → Schedules**. The status strip and job rows update every two seconds while visible. Overview, Sync wizard and Signature review also show the active job. If contact is lost the page marks its last snapshot as stale. Polling does not extend the administrator session. Jobs continue after logout.

- **Queued** means the job is due. One job runs at a time. An NVD backfill or weekly reconciliation can take several minutes.
- **Running** shows elapsed time and the current step. Depending on the source, this includes a Git fetch, downloaded MiB, NVD year, incoming record count, index update, inventory matching or database verification. Some operations cannot report intermediate counts.
- **Stored** refers to the latest recorded population. The incoming count may cover only a delta. Neither value represents a completion percentage.
- **Retry scheduled** indicates failure. Check the previous error, storage and outbound HTTPS. Use **Retry** to queue the job early. The last failure remains visible during a retry until success. Truncated NVD downloads are discarded before another attempt.
- **Paused** jobs require an explicit resume. Weekly reconciliation can also refresh CVE and NVD data. Pause that job separately when needed.

On upgrade, existing CVE and KEV records can lack publication dates. Beta.12 queues missing indexes for enabled sources and prioritizes them ahead of long imports. A complete CVE import may be needed once. The dashboard refreshes every ten seconds and shows a status instead of an invented zero while the date index is unavailable. No separate database migration command is needed.

## Build a check for an advisory

1. From the dashboard open **CVEs to review** or **KEVs to review**. Alternatively search **CVE Database** or **Threat Library**. The lists count seven UTC dates using publication and KEV addition dates respectively. They can overlap. The counts exclude explicit references in the installed CRS catalog and managed pack. Service-specific checks stay visible for other deployments.
2. Choose **Build check**. Review the source, vendor guidance and affected versions. Only use a restriction if a documented mitigation applies to this service.
3. Choose one HTTPS service, GET or POST, and an exact literal path. Record the reference and reason without credentials or customer request content. This does not accept executable expressions, wildcards, payloads or query parameters.
4. Choose **Test and submit for review**. The isolated worker checks the matcher and compiles a literal ModSecurity control. A successful submission is pending. In **Approval Queue**, select **Monitor** to observe matches before any blocking. Manual checks cannot be automatically promoted.
5. Review hits, false-positive risk and service health. Blocking requires a clean observation window, sufficient samples, unchanged advisory and service binding, successful isolated validation, origin health and a manual decision in the maintenance window. Retire the check when the vendor fix is deployed.

The runtime uses the gateway's service-specific method and decoded-path matcher. The worker compilation is an independent validation step. A path match cannot distinguish a legitimate request to that endpoint from an exploit. This control is unsuitable for vulnerabilities without an HTTP path mitigation. It does not establish full CVE protection or replace patching.

**Custom CVE checks** counts non-retired proposals including pending or monitoring entries. **Loaded attack signatures** counts attack-tagged IDs accepted by ready worker pools. Open the corresponding list to inspect scope and state.

## Verification on December 16, 2026

In a disposable gateway, Chromium started a real KEV import using **Run now** and observed the page return to Scheduled with 1,828 stored records and a next execution one hour later. To repeat with outbound access to CISA, run `PYTHONPATH=.:scripts PR0TECT_CHECK_LIVE_KEV=1 python scripts/check_gateway_ops.py` in the development environment with Playwright and native WAF dependencies. This option uses a temporary gateway database.

The managed browser test also exercised live progress without losing edits, all six dashboard counters, the advisory builder, input errors, pending review and desktop fit at 1920 × 1080, 1600 × 900, 1366 × 768 and 1280 × 720. The native worker test used an isolated synthetic service and an accelerated observation clock. It confirmed forwarding in monitoring mode, no origin receipt for a blocked request, forwarding on an unrelated path and restored forwarding after retirement. These controls do not validate exploit coverage for a real CVE.

The fresh installer, browser settings checks and 47 focused tests passed. No running systemd gateway was restarted during these tests.

The full regression suite ran 526 unique cases. 517 passed, nine optional environment checks were skipped and none failed.
