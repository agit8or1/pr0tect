# Beta.27 · CVEs without checks

![Dashboard with CVE and KEV gaps and an empty service inventory](gateway-evidence/beta27/gateway-1366x768.png)

## Which CVEs need attention?

Open **Coverage → Service inventory** and save the installed vendor, product and version for each HTTPS service. Confirm that synchronization and inventory analysis have completed.

**CVEs without checks** counts each affected CVE once if at least one inventoried service lacks an active CVE-specific path check. **KEVs without checks** shows the known exploited subset. Open either count to see affected services. If two services lack a check for the same CVE, the dashboard counts one CVE and the detail view shows two service findings. Search and service filters update both result totals across all pages.

A zero with no inventory means no services have been assessed. Check **Version gaps** for uncertain matches. A monitoring check can detect without blocking. A blocking path restriction provides partial coverage. Apply vendor fixes even if a check is active. Other protections may still apply to a service without a dedicated check.

## What can I do next?

![An isolated service finding and the four next-action filters](gateway-evidence/beta27/gap-actions.png)

| Filter | Next action |
| --- | --- |
| Test signed template | Read its scope and limitations. Use **Test and propose** to submit it for review. |
| Review pending check | Inspect test results and the service binding in the approval queue. |
| Inspect inactive check | Check deployment state, service availability, maintenance and patch engine suspension. |
| No template or check | Consult the vendor. If a documented HTTP restriction applies, use **Build documented check** and test it. Some vulnerabilities can only be addressed at the application or host. |

These four counts use service findings. They cover the full inventory. **Unmapped feed records** remains available in Coverage for research across all products. Feed publication counts do not show exposure on your services.

## Verification and recovery

Playwright followed both dashboard links and checked all four filters using a disposable gateway and a Jenkins advisory test fixture. The dashboard captures use an isolated service and a synchronized feed snapshot. The separate Coverage capture shows a later test step with inventory saved. The backend pagination test recorded 56 uncovered service findings across two distinct CVEs, including one known exploited CVE. Monitoring, unknown versions and pending reviews were tested separately.

Desktop checks covered [1280×720](gateway-evidence/beta27/gateway-1280x720.png), [1366×768](gateway-evidence/beta27/gateway-1366x768.png), [1600×900](gateway-evidence/beta27/gateway-1600x900.png) and [1920×1080](gateway-evidence/beta27/gateway-1920x1080.png). See also [light mode](gateway-evidence/beta27/gateway-light.png) and [Customers](gateway-evidence/beta27/customers.png).

This release uses the existing cached assessment and adds no dependency or migration from beta.26. It does not install signatures or change enforcement. See [signature upgrades](BETA26.md) and [gateway upgrade and rollback](UPDATE_CHANNELS.md). Back up the private VM and use an isolated lab.
