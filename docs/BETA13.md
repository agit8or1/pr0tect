# Service findings and automatic assessment

Beta.13 is for isolated evaluation. Follow the [upgrade procedure](UPDATE_CHANNELS.md) and verify application revision `7087bbc0b830`. No firewall change, new system package or destructive data migration is required. The intelligence control file retains service bindings, imported components, policies, jobs and approvals. Existing inventories default to no additional staging. The assessment is rebuilt from the retained database at startup.

## Set up an inventory once per HTTPS service

1. Sign in as a platform administrator. Choose **HTTPS inventory** on the dashboard or **Threat Intelligence → Protection Gaps**. If there is no HTTPS route, add your authorized test service first. An encrypted TCP passthrough route cannot use these HTTP controls.
2. Select the service. Enter a product prefix and choose **Find product names**. Match the vendor and product used by the CVE publisher to your actual installation. Enter the installed product version. OS, application label and build are descriptive fields. They do not substitute for a product version.
3. Optionally add CycloneDX components or SPDX packages. A blank import preserves existing components. Replace the component list explicitly or select the removal checkbox. Use separate inventories for separate services.
4. Optionally check **Automatically queue validated signed mitigations**. Eligible templates are tested in isolation and sent for human review. Any existing explicitly authorized deployment policy still applies. AI generation is controlled separately under **AI Rule Generator**.
5. Choose **Save and correlate**. Open **Service findings**. Analysis repeats after feed updates and on restart. **Recheck inventory** runs against stored local records without downloading or scanning a customer network.

## Decide what to do

| Finding | Next action |
|---|---|
| Applicable KEV | Prioritize the vendor action and confirm the affected installation. KEV membership establishes exploitation elsewhere. It cannot establish a compromise of this service. |
| Affected | Verify the installed build and plan the vendor update. Apply available compensating controls while the fix is pending. |
| Version uncertain | Confirm the publisher, product, version syntax and vendor guidance. An uncertain match cannot trigger automatic staging. |
| Managed mitigation available | Read its limitations and consider a tested proposal. Isolated control success verifies only the specified behavior. |
| No dedicated check | Look for a documented HTTP mitigation. Use **Build documented check** only when restricting one method and path is appropriate. Otherwise follow the vendor remediation. |
| Partial restriction | A service-bound blocking check is configured on a running service. Check monitored hits, false positives and vendor patch status. Complete exploit prevention is unverified. |

Use **Approval Queue** to observe or retire proposals. Retired templates are suppressed for the same service binding during automated runs. If a service identity changes, confirm its inventory again. Updating an inventory does not remove deployed rules. Review them separately after patching.

## Matching and limits

The local database uses indexed product lookups, case-insensitive vendor matches, explicit version lists, supported semantic version bounds and a restricted numeric Maven comparison. Qualified Maven versions, complex version changes and unsupported ranges may remain uncertain. Inventory spelling matters. An unknown product name may return no candidates. The gateway cannot infer installed versions or backported patches from an HTTPS listener.

Findings are deduplicated by service and CVE across matching components and aliases. When different entries disagree, an affected match takes priority over uncertainty. The display shows the highest recorded CVSS score across matching records, EPSS when present and CISA guidance when available. Counts cover inventoried services only. An unavailable source is not evidence that a service has no vulnerabilities. The global seven-day lists remain available under **Feed changes**.

The signed pack has two CVE-specific templates and two generic path restrictions in this build. There are no new attack signatures in this release. A CRS reference is informational. A CVE record cannot authorize a new blocking rule. External AI calls remain optional and are limited to the configured structured proposal workflow. Additional vendor mitigations still require documented guidance, independent testing and approval.

## Acceptance evidence

The December 16 isolated test used a disposable HTTPS service with Jenkins 2.441 inventory and a downloaded snapshot of 448,452 CVE records and 1,828 KEVs. It returned 61 affected and 77 uncertain service findings, including one applicable KEV. Isolated validation and opt-in staging completed in 1.31 seconds on this VM. The Jenkins CLI mitigation entered pending review. Updating the test inventory to 2.442 removed that advisory from the affected set. This measurement covers inventory correlation and rule validation only. No production network, client data or exploit attempts were involved.

Chromium confirmed dashboard fit at [1280 × 720](gateway-evidence/beta13/findings-1280x720.png), [1366 × 768](gateway-evidence/beta13/findings-1366x768.png), [1600 × 900](gateway-evidence/beta13/findings-1600x900.png) and [1920 × 1080](gateway-evidence/beta13/findings-1920x1080.png). The [KEV detail](gateway-evidence/beta13/applicable.png) shows the tested proposal pending review. The suite covered 528 cases, with 519 passes and nine optional environment skips. The separate browser tests covered product selection, filters, reanalysis, proposal creation and button fit.
