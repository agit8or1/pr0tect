# Standalone development handoff

## 2026-12-15 · December 21 rehearsal

Hold production installation. Work only on codex/p1-service-inventory. Preserve the installed instance. Use disposable state, synthetic clients and loopback listeners.

Baseline fb656a98b37196ed7df7708d1014f5f9b4353222. [Verification run 136](https://github.com/agit8or1/pr0tect/actions/runs/49551004936) succeeded. Previous operator report of 370 passes and 8 skips awaits reproduction. Local commands failed before execution during sandbox loopback initialization. VM resources, checkout, logs, installed version and service health remain unknown.

Recounted [roadmap](roadmap.json) entries with development at 100, CI and lab evidence and no blocker. 95/103 qualify and zero carry production approval. Evidence flags alone cannot verify deployment behavior.

- P6-05 needs dedicated capacity and recovery trials. [December 15 smoke results](CAPACITY.md#december-15-regression-check) for 3cb0dc7 show 254.270 HTTP/1.1 and 230.671 HTTP/2 requests/s with inspection. All four HTTP/1.1 latency deltas exceeded budget.
- P6-08 needs independent signed assessment.
- F1-03 and F7-04 need real RD Gateway clients and reconnection trials.
- F4-06 needs isolated OPNsense and pfSense checks.
- F5-01 needs provisioning and recovery on three hypervisors.
- F5-05 needs a VM with at least 40 vCPUs.
- F7-03 needs an isolated Exchange deployment.

## Live application work

Source review of pr0tect/web_services.py and pr0tect/ui/wizard.js confirms the installed wizard uses its own HTTPS listener. It checks method and body size. Synthetic gateway benchmarks and Atlas rules cannot establish live WAF coverage. Certificate replacement currently requires route removal. Track these gaps separately from the roadmap score.

1. Improve certificate visibility and connection guidance in the wizard. Exercise the [browser and socket checks](WEB_SERVICES.md#reproduce-the-checks) on the resulting revision.
2. Verify replacement and renewal with disposable certificates, including failed rotation, restart and rollback. Test live HTTP and HTTPS policies independently of lab traffic.
3. Run [readiness](TEST_READINESS.md#reproduce-the-check) with isolated storage. Record exact revision, pass, failure and skip totals, recovery results and separate capacity results for each listener. Keep all secrets and raw logs out of this file.

## 2026-12-15 · Dashboard changes and verification

- 8a39a57 and ba766eb add gateway certificate date warnings and status-specific connection guidance with regression coverage. Renewal remains manual.
- 949f81f and 848b736 add live HTTPS totals and tests. The totals read only the web snapshot. Failed starts contribute to stopped listeners. They contribute no traffic. See the [operator guide](WEB_SERVICES.md) updated in 25f0edb.
- Executed 18 JavaScript assertions in V8 for expiry boundaries, response guidance, errors and listener counts. Checked empty, review and populated view rendering separately. These checks used test inputs. The live Chromium enrollment and onboarding exercise remains pending.
- [Application and test revision](https://github.com/agit8or1/pr0tect/actions/runs/49582484906) and [operator guide revision](https://github.com/agit8or1/pr0tect/actions/runs/49582675752) have separate hosted runs. Check their final status and the latest branch run before resuming. The baseline hosted Python log recorded 378 tests including 7 skips, giving 371 passes and zero failures. Keep the prior VM report separate.
- Recomputed the [historical smoke data](capacity-smoke-20261215.jsonl). With inspection, each protocol recorded 1,040 observations and zero gaps, errors or losses. HTTP/2 client dispatch lag reached 235.031 ms at p99. Repeat with separate resources before attributing throughput loss to inspection.
- Source review found that pr0tect/software.py stages a launch target after a gateway check. The [current install procedure](TEST_INSTALL.md) requires restart and manual reversal. Test automatic recovery from a failed launch separately. The configuration snapshot in pr0tect/recovery.py does not include the live web route database. A successful lab restore cannot certify recovery of those routes.
- Next session should verify local Git status and branch divergence before updating any checkout. Check the installed unit and sanitized health information read-only. Run disposable listener and browser checks, then exercise restart and recovery with separate state. Do not use installed data as a fixture.

No new acceptance credit. The eight criteria above and the live deployment gaps remain open for December 21.

## Package verification follow-up

The first dashboard change failed the container checks because the private QA inventory still identified the prior wizard. Recomputed the file table and canonical subject for a62a172 after reproducing both prior hashes and the original wizard hash. Only pr0tect/ui/wizard.js changed inside the package. Consult the verification run for the pin update before relying on container or restore results. No independent review or production approval is implied.

## 2026-12-15 · In-place HTTPS certificate replacement

The corrected baseline [run 144](https://github.com/agit8or1/pr0tect/actions/runs/49586576768) passed with 371 Python passes and 7 skips. The origins matrix was skipped.

Source 3086bff9f41f2eaafeb7e50f1c41456f676bcf4a adds certificate replacement for active and failed HTTPS routes. The dashboard and listener retain the route, policy and counters. The [operator guide](WEB_SERVICES.md#replace-a-gateway-certificate) covers verification and reversal. The issuer must still provide renewed credentials.

V8 checks covered cancellation, failed validation feedback and the replacement request. Two new socket tests cover the served identity, restart, failed validation, failed writes and explicit retry. Check the hosted verification run on the package pin commit for test results. The separate Playwright test now covers replacement and policy continuity. It still needs an isolated Chromium run. The VM shell failed during sandbox initialization. No production changes or acceptance credit.

## 2026-12-15 · Live listener rules

Source 08d8f9dfda886179538ee1928080e250290721c2 connects the live HTTPS listener to the existing custom rule engine. Operators can match a literal method and path or require a named JSON string field on a Forms POST. Changes are limited to monitoring mode. See [rule semantics and limitations](WEB_SERVICES.md#protect-a-specific-endpoint). These rules do not provide general signature detection or server-specific URL normalization.

V8 passed 21 dashboard assertions. A new loopback test covers monitoring, enforcement before forwarding, unavailable bodies, persistence and rule removal. Confirm hosted results on the corresponding package pin commit. Browser checks now cover the rule panel, replacement and continued blocking. Record live wizard testing separately from the exported dashboard checks. Installation remains on hold.

## 2026-12-15 · Browser evidence and live route backup

[Run 145](https://github.com/agit8or1/pr0tect/actions/runs/49588540370) passed the certificate revision with 373 Python passes and 7 skips. [Run 148](https://github.com/agit8or1/pr0tect/actions/runs/49589390493) passed the live Chrome job at 4f58bf3. The isolated browser completed MFA enrollment, connection correction, listener activation, adding a request rule, blocking, certificate replacement and loss of origin connectivity. This is hosted evidence. The dedicated VM remains uninspected.

Source 1217f7176098b55da2658f47b2036bc6fb272f61 adds an [encrypted live route backup and offline restore](WEB_SERVICES.md#back-up-live-https-routes). This is separate from the existing configuration snapshot. It excludes administrator accounts and MFA. The new tests verify recovery of a blocking route and a fresh empty database, altered ciphertext, wrong keys, insecure key permissions and existing destinations. Verify the corresponding pin run before giving test credit.

Continue with isolated host recovery, renewal through an authorized issuer, automatic upgrade reversal, HTTP support, live traffic performance and the eight open criteria. No production approval.
