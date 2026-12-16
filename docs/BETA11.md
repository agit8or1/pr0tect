# Operating beta.11

Use [Software updates](UPDATE_CHANNELS.md) on an isolated test VM. The application revision is `19377051bc83`. The upgrade animation is part of the installed UI. A browser running an older version still uses its previous upgrade screen until the upgrade completes. Afterward, the status indicator follows download, file verification, dependency changes when required, gateway and worker tests, launcher selection and automatic restart. Wait for the selected revision to respond and sign in again. An interrupted connection does not confirm success. Check the running revision before retrying.

## Synchronize advisories

Open **Threat Intelligence → Sync wizard**. Choose sources and intervals, review the plan and select **Enable and sync now**. The scheduler queues selected sources and runs them sequentially in the gateway. It continues after logout. Unselected jobs retain their settings. Use **Schedules** to inspect progress, pause a job or retry a failure. Weekly reconciliation also refreshes CVE and NVD data. Pause it separately when suspending those downloads. Allow several GiB for the initial import and staging. Signature checks require separate approval before a ruleset can change.

The first CVE sync after upgrade rebuilds publication dates from the full CVE List. The local SQLite additions are `publication`, `publication_date` and `dated_sources`. Old sources display Unknown until their first full dated import. These tables contain no customer traffic.

## Review signatures

**Attack signatures** counts unique attack-tagged IDs accepted by ready worker pools. The default pool can load signatures even without a running HTTPS route. Review the rule list and per-service settings before drawing conclusions about coverage.

The dashboard links to two **Signature review** lists. One uses CVE publication dates and the other uses CISA KEV addition dates, over today and the preceding six UTC dates. Both omit IDs explicitly referenced by the installed CRS catalog or signed managed pack. Items can appear in both lists. Review the individual record, check **Protection Gaps** against your inventory and prioritize vendor fixes. A generic rule may help. An explicit reference alone does not establish effective protection. A vulnerability outside the HTTP request path may have no suitable gateway mitigation.

The [passive honeypot](HONEYPOT.md) remains a separate loopback lab sensor. The managed gateway does not launch it or count its observations.

## Test and control AI

**Settings → AI API** manages the single-model traffic analysis connection. Save the key and model, enable it and use **Test AI API**. That test sends a short fixed prompt. Only **Analyze traffic now** sends aggregate traffic counts. The connection status resets on restart or settings changes.

**Threat Intelligence → AI Rule Generator** has separate credentials, models and accounting.

1. Select the provider and two different models. Set the per-call reserve and monthly cap for external providers. Optional input and output prices are in cents per million tokens. Use the same currency and rates for both models or leave pricing unknown.
2. Enable AI access. Leave scheduled suggestions off for manual operation. Save the settings and select **Test saved models**. The test sends a fixed JSON request to each model. Each attempted call consumes a reserve. A failed first call stops the test. The last test status is stored locally.
3. Select an HTTPS service and a signed mitigation. **Test & propose signature** runs deterministic checks without AI. Existing approved policy settings can place a trusted template in monitor mode. **Suggest with AI** requests a restricted proposal and independent review. AI proposals stay pending for human review. Use **Create custom rule** for manual path restrictions.
4. To schedule suggestions, check the schedule option, choose the interval and save. Each run considers applicable signed mitigations. Disabling the schedule leaves manual requests available. Disabling AI stops both. Review pending items in **Approval Queue**.

The AI generator ledger covers generator, reviewer and test calls across providers by UTC month. Cost estimates cover only calls with reported token counts and configured rates. Provider invoices can differ due to pricing tiers, discounts, retries or missing usage. The analysis API has separate usage. No provider billing account is queried.

## Isolated verification on December 16, 2026

The public CVE List sync stored 448,452 records. CISA KEV sync stored 1,828. A Chromium session opened both dashboard review lists against the imported SQLite database. It found 4,264 new CVE publications and seven KEV additions without an explicit mapping in the local CRS catalog or managed pack. The test also advanced to the second page of CVE results. These are snapshot counts and can change on the next sync. The VM catalog contained 634 IDs including setup and 257 attack-tagged entries. Dashboard counts depend on the ready worker manifests.

The managed gateway browser suite passed at 1920 × 1080, 1600 × 900, 1366 × 768 and 1280 × 720. It exercised the wizard, manual and AI proposals, schedule toggle and provider test. The settings browser suite checked the upgrade animation, reduced motion, changing worker status, failure recovery and traffic analysis connection check. Provider tests used isolated responses and a local transport fixture. No external AI billing, customer deployment or systemd restart was tested. The isolated fresh installer and 42 focused unit tests passed.

The regression suite covered 521 unique cases. The initial run had 510 passes, nine optional skips and two issues while release documentation was being assembled. The guest installer pin and guide link checks both passed on rerun with the complete release files, for 512 passing cases overall.
