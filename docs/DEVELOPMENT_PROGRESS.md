# Standalone development handoff

## Current checkpoint · 2026-12-15

**Hold installation.** The roadmap still records 95/103. See the eight open items below. The next testing checkpoint is December 21. VM commands failed during sandbox loopback initialization. No installed service, logs or VM resources were inspected. No local deployment or reboot was attempted.

[Hosted run 150](https://github.com/agit8or1/pr0tect/actions/runs/49590418010) passed at [ecb4bf3](https://github.com/agit8or1/pr0tect/commit/ecb4bf3f74c2b8589f9fc7eed30218800b667f4d). Python discovery ran 383 tests in 217.892 seconds with 376 passes, seven skips and zero failures. Live Chrome, offline dashboard, private upgrade and reversal, and second-runner restore passed. The origin matrix was skipped. The new live route archive tests ran in the Python suite. The second-runner exercise covers the separate configuration backup.

The authenticated browser test exercised first-run setup and MFA, failed connection and correction, initial zero counts, adding a path rule, monitoring and enforcement, certificate replacement and loss of origin connectivity. Socket tests covered invalid replacement keys, storage failure, JSON contracts, restart and encrypted offline route recovery. Follow the [live operator guide](WEB_SERVICES.md) for current controls. Older entries below describe the state at their listed revisions.

### Live HTTPS smoke measurement

The [hosted listener job](https://github.com/agit8or1/pr0tect/actions/runs/49590418010/job/152705943068) measured 960 verified responses in 2.2016 seconds at 436.05 requests/s with eight clients. The origin received 880 requests. The gateway denied 80. No unexpected response or listener error was recorded.

| Request | Count | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Read | 640 | 18.143 | 18.869 | 26.181 |
| Valid JSON | 240 | 17.907 | 19.012 | 28.411 |
| Policy refusal | 80 | 9.377 | 9.856 | 15.183 |

These are absolute timings with fresh TLS connections, shared resources and no inspection-off baseline. The [reproduction procedure](WEB_SERVICES.md#measure-the-live-https-listener) is separate from P6-05.

### Resume here

1. Confirm the branch and preserve local changes. Inspect VM resources, unit health and sanitized logs when shell access works. Rehearse in new directories on loopback.
2. Test offline restoration of routes plus operator recovery on separate disposable machines. Check startup after an interrupted upgrade and after certificate expiry.
3. Continue issuer-driven renewal, automatic upgrade reversal, HTTP listeners, live source controls and additional WAF coverage. Explicit certificate replacement and exact path or JSON rules address only part of that work.
4. Collect target-lab evidence and independent signed findings before reconsidering installation.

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

## December 15 · Explicit HTTP services

Source fffb2f65cdb5a7eb9a826f7ce82beb0af302f7de adds private HTTP/1.1 from client to gateway and gateway to origin. HTTPS remains the default for existing and new routes. The management listener remains HTTPS. See the [operator procedure](WEB_SERVICES.md#add-an-isolated-http-service). Browser and loopback regression cases cover HTTP selection, policy enforcement and persistence. Check the package pin run for executed results.

The dedicated VM command sandbox still fails before execution. The installation hold and the eight open criteria remain in effect.

## December 15 · Automatic deployment of renewed certificates

Source 4be4d81ff124f583d4fe94a008eced236abe4181 adds a local issuer deploy hook and a service-side renewal queue. See [issuer delivery](WEB_SERVICES.md#automate-renewed-certificate-delivery). The issuer is optional and remains responsible for issuance. A private key is staged only in the service database. Pending renewals are excluded from backups. Tests exercise service startup, live reload, rejection and persistence. Review the matching verification run before assigning evidence. No public CA or production service was contacted.

## December 15 · HTTP completion investigation

The first HTTP rehearsal stalled while a loopback client waited for the end of the GET response. Source 15a6b178cba7d1e0da3a32f0047bab93a4347ba2 omits zero-length h11 chunks from socket writes and bounds fixture cleanup. Require a fresh passing HTTP browser and Python run before relying on the change.

## December 15 · Startup fallback and HTTP browser retest

[Run 155](https://github.com/agit8or1/pr0tect/actions/runs/49595660004) passed the live Chrome and HTTPS smoke job after removing empty response write buffers. Chrome exercised explicit plaintext HTTP in addition to the HTTPS onboarding and replacement flow.

Source c41cb49485365114e4915deb3dcfcc2374d1f218 adds a one-shot launcher for systemd updates. The prior build is selected before starting the candidate. A successful listener and package check selects the candidate for future starts. See [startup fallback](TEST_INSTALL.md#startup-fallback-on-systemd). Verify with the Linux subprocess tests on the pin revision. No installed service was restarted. An authorized isolated systemd upgrade and recovery rehearsal remains outstanding.

## December 15 · Per-listener source controls

Source fb5fd2d80cc295e76ce3d8379b3dbf769c4a8fb5 adds [IPv4 policy and country mapping](WEB_SERVICES.md#restrict-client-networks-and-countries) to HTTP and HTTPS services. Client identity comes from the socket peer. No feed is required. Monitoring records violations and blocking refuses requests before forwarding. Check the hosted browser and socket tests for configuration, restart and enforcement. Installation remains on hold pending the eight roadmap gaps and operational validation.
