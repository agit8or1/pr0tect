# Standalone development handoff

## Current checkpoint · 2026-12-20

**Hold.** Started from cd965db on the authorized development branch. [v0.1.0-dev.6](https://github.com/agit8or1/pr0tect/commit/c61ef7d0c06aa9d1d3aaa987a9fbceea076018e5) adds checked destination changes for paused listeners with durable save, preserved policy, no automatic resume and correction on failure; the pilot HTTP/2 path batches up to 64 KiB of response data per flush. Targeted web sockets (23), framing (3), sessions (9), gateway (10) and dashboard JavaScript checks passed. In-memory writes for 256 KiB fell from sixteen to four. [Paired capacity](CAPACITY.md#december-20-bounded-http2-write-comparison) recorded 49,920 responses without errors or audit loss. One candidate HTTP/2 pair missed p99, so no speedup or acceptance credit is claimed. Full local readiness exited 2 (HOLD), with 407 Python passes and eight skips. [Hosted CI](https://github.com/agit8or1/pr0tect/actions/runs/50635221302) passed browser destination correction, 409 Python passes (six skips), disposable systemd install/restart/authentication, package reversal, inactive second-runner restore and 18 of 18 synthetic Apache/Nginx/IIS workflows. The web-server matrix excludes HTTP/2 and native applications. All 113 package files and both installer downloads matched their Git hashes. Human usability review remains open. Installation remains on hold.

## Current checkpoint · 2026-12-19

**Hold.** Started from afee8ae on the authorized development branch. [v0.1.0-dev.5](https://github.com/agit8or1/pr0tect/commit/35092f634616897f6aba716f09022758f680c354) adds bounded automatic live destination checks, explicit stale/unknown states, a Needs attention summary and cancellation during pause/removal. No change to saved configurations or policy. Local socket tests (22), dashboard (7), version (1) and JavaScript checks passed. A five-listener fixture maintained normal allowed and denied client responses while four probes stalled and the fifth was cancelled. [Paired capacity smoke](CAPACITY.md#december-19-regression-check) passed response and audit integrity but missed the HTTP/2 latency targets. Full local readiness completed with exit 2 (HOLD), 403 Python passes and eight skips. [Hosted CI](https://github.com/agit8or1/pr0tect/actions/runs/50492433664) passed the browser outage and recovery rehearsal, 405 Python passes (six skips), disposable systemd restart and authentication, package reversal and second-runner inactive restore. All 113 files and both installer downloads match their pinned Git hashes. Human usability review remains open. No independent review, new acceptance credit, production traffic or user-system changes.

## Current checkpoint · 2026-12-18

**Hold.** Started from 396a044 on the development branch. [v0.1.0-dev.4](https://github.com/agit8or1/pr0tect/commit/466d87b4118097392b4922caa4cc4fe3547d2d14) adds durable [pause and resume](WEB_SERVICES.md#pause-and-resume-a-service) for HTTP and HTTPS routes, encrypted recovery, destination and port checks, storage failure rollback, and a candidate capability guard. Local socket tests (19), update tests (19), dashboard tests (7) and JavaScript checks passed. A two-listener fixture verified 41 responses with no errors on the unaffected service. Full local readiness exercise exited 2 (HOLD), with 400 Python passes and eight skips. [Hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50308000130) passed live onboarding, 402 Python passes (six skips), disposable systemd restart and private authentication, package upgrade and reversal. Second-runner isolated restore passed with no listeners activated. The 113-file application inventory and both downloaded installer hashes verified. Human usability review remains open; see [readiness evidence](TEST_READINESS.md#december-18-verification). The pause control interrupts traffic; it is not transparent failover. No new acceptance credit or user-system changes.


## Current checkpoint · 2026-12-17

**Hold.** Started from 3aecb848 on the authorized development branch. [v0.1.0-dev.3](https://github.com/agit8or1/pr0tect/commit/352a65c11c6be8840313b674a7d11a2c573a761d) adds the basic live request indicator pack (three patterns) with monitoring, blocking, per-category counts and unavailable-body reporting. Existing routes are unchanged. Verified local sockets and offline recovery. The UI update preflight rejects an incompatible indicator capability and preserves the current launcher. Full local Python discovery: 404 tests, 396 passed, eight skipped. Four listener smoke measurements verified 3,840 responses; see [results](WEB_SERVICES.md#december-17-paired-indicator-smoke). [Hosted CI](https://github.com/agit8or1/pr0tect/actions/runs/50066557791) passed authenticated browser onboarding, 398 Python passes (six skips), the disposable systemd fresh and repair restart fixture, package reversal and inactive restore on a second runner. Local Chromium failed to launch because its binary was unavailable; the hosted browser supplied the missing automated evidence. Full local readiness exercise exited 2 (HOLD), with no rehearsal failures. No user VM or other repository was accessed. No new roadmap credit; dedicated performance, independent review and native target environments are still missing.


## Current checkpoint · 2026-12-15

**Hold installation.** The roadmap still records 95/103. See the eight open items below. The next testing checkpoint is December 21. VM commands failed during sandbox loopback initialization. No installed service, logs or VM resources were inspected. No local deployment or reboot was attempted.

[Hosted run 157](https://github.com/agit8or1/pr0tect/actions/runs/49596269775) passed at [4ab6419](https://github.com/agit8or1/pr0tect/commit/4ab6419b770b9f8a88f14b4f3967c800294d3b88). Python discovery ran 390 tests in 241.579 seconds with 383 passes, seven skips and zero failures. Live Chrome, the offline dashboard, private upgrade and reversal and second-runner restore passed. The IIS, Apache and Nginx matrix was skipped. The second-runner exercise uses the configuration backup. Live route archive tests ran in the Python suite.

Chrome exercised first-run MFA, connection correction, initial zero counts, live source controls, path restrictions, monitoring, blocking, certificate replacement, origin failure and explicit HTTP onboarding. Earlier HTTP checks stalled waiting for a connection to close. Removing empty response buffers resolved the observed stall. Browser and socket checks passed again in runs 155–157.

The [live operator guide](WEB_SERVICES.md) covers network allow lists, local reputation and country mappings, requests, certificate delivery and encrypted route backups. The optional issuer hook consumes certificates supplied by an external issuer. The [startup fallback](TEST_INSTALL.md#startup-fallback-on-systemd) has isolated Linux launcher tests. An installed systemd recovery exercise remains open. Later sections are historical entries from their respective revisions.

### Live HTTPS smoke measurement

The [hosted listener job](https://github.com/agit8or1/pr0tect/actions/runs/49596269775/job/152727016396) measured 960 verified responses in 3.549 seconds at 270.50 requests/s with eight clients. The origin received 880 requests and the gateway denied 80. No unexpected response or listener error was recorded.

| Request | Count | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Read | 640 | 29.212 | 30.106 | 30.932 |
| Valid JSON | 240 | 28.984 | 29.674 | 30.442 |
| Policy refusal | 80 | 15.020 | 15.755 | 15.977 |

These are absolute timings with fresh TLS connections, shared resources and no inspection-off baseline. The [reproduction procedure](WEB_SERVICES.md#measure-the-live-https-listener) is separate from P6-05.

### Resume here

1. Confirm the branch and preserve local changes. Inspect VM resources, unit health and sanitized logs when shell access works. Rehearse in new directories on loopback.
2. Test offline restoration of routes plus operator recovery on separate disposable machines. Check startup after an interrupted upgrade and after certificate expiry.
3. Rehearse an actual issuer hook and a failed systemd trial on disposable hosts. Verify supported application workflows, upstream compatibility, source classifications and non-web traffic separately. Keep the management interface private.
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

## December 15 · Finding and using the login page

Source 27f65da3942ae4add678a76bff4e1148bf7f8091 adds the read-only pr0tect-admin url command for updated installations. [Find the login page](TEST_INSTALL.md#find-the-login-page) also covers older installations. The authenticated browser rehearsal now covers logout, returning with a fresh MFA code and the /login bookmark. Check the corresponding hosted run. No installed credentials, setup links or server addresses are included here.

## December 15 · Sequential HTTP/1.1 connections

Source 51ad56f722cad5d31d58fccf16878e0b7d776c2e adds opt-in keep-alive with bounded requests, per-request inspection, idle cleanup and per-client upstream TLS reuse. The listener smoke run now records both fresh and persistent modes. Compare actual response counts, denied requests, handshake counts and latency before drawing conclusions. Hosted measurements cannot satisfy P6-05.

## December 15 · Versioned development builds

Source 0ffa941cb1664e294292473e7821a912af76ec6f introduces v0.1.0-dev.1. The menu and CLI use the same bundled version. The [version panel](TEST_INSTALL.md#version-and-revision-history) includes nine earlier unversioned Git revisions and separates version notes from actual installation events. The local record distinguishes staging, activation and starting a different revision. No local deployment or production approval.

The hosted Chrome smoke job on [run 160](https://github.com/agit8or1/pr0tect/actions/runs/49601338654) recorded 960 expected responses in each mode, with 880 upstream TLS connections in fresh mode and 80 using sequential reuse. It measured 272.77 and 1188.32 requests/s respectively. These short closed-loop runs cannot establish dedicated capacity or inspection overhead.

## December 15 · Pause before VM verification

[Run 161](https://github.com/agit8or1/pr0tect/actions/runs/49602021584) passed on 9dbf3cbf9a28 with 390 tests passed, zero failed and seven skipped. Hosted loopback smoke measured 468.8 requests/s with fresh connections and 2,280.71 with reuse, 960 expected responses per mode. These rates describe the CI runner only. The recorded roadmap count remains 95/103. Production remains on hold.

The operator used the update UI. The VM shell failed during sandbox loopback initialization before service inspection. The installed revision, selected launcher and any fallback remain unconfirmed. No service or installation changes were made in this session.

Resume on codex/p1-service-inventory for the December 21 checkpoint.

1. Preserve checkout changes and inspect systemd and the running build read-only. Compare against the private start link, build metadata and installation history. Keep sensitive details local. The last reviewed package is v0.1.0-dev.1 at 0ffa941cb166.
2. Finish **About → Hardware and capacity**. The design draft remains outside the build. Use the dashboard's machine snapshot from sizing.hardware() and reuse sizeGateway in the UI. Show effective CPU and RAM, one-process HTTPS planning bars for portal, JSON API and downloads, with request frequency, connections and payload assumptions. Distinguish TCP/UDP session limits from measured throughput. Handle offline and undersized hosts without invented values. Test narrow screens, browser navigation and the sizing wizard link.
3. Show running and next-launch revisions side by side in Software updates. Test missing targets, staged installs, failed startup and rollback in isolated directories. Refresh version notes and the QA inventory after verification. Keep the installed service untouched.

## December 16 · Startup status and host planning

Base [11d6ea5](https://github.com/agit8or1/pr0tect/commit/11d6ea571a8fde9f257c287625262faa7d678174) passed [hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/49604388232), including private upgrade and restore and live wizard. The optional origins matrix was skipped.

Source [4c8ac63](https://github.com/agit8or1/pr0tect/commit/4c8ac63d6a8f2f40f6bbaf89c3e97f1b390c28b7) identifies v0.1.0-dev.2. The software page distinguishes running, staged and unavailable launcher metadata, refuses update selection with an unavailable launcher, and keeps the dashboard accessible if prior package metadata is missing or invalid. The browser exercised all three states using a disposable pointer without running a staged package. About shows effective resource limits and example demand with a sizing wizard link. The isolated Chromium path passed first-time enrollment, service correction, status navigation at narrow and wide sizes, policy enforcement and certificate replacement. Eighteen focused Python tests and offline JS checks passed locally. The package and headless install instructions are pinned to this candidate. No installed VM inspection or modification.

Local [live listener smoke](WEB_SERVICES.md#december-16-listener-smoke) forwarded 880 requests and denied 80 in both modes. Reuse reduced upstream connections from 880 to 80 and completed 1549.03 requests/s in the short fixture, with 285.31 requests/s in fresh mode. These are not dedicated capacity results. The eight roadmap gaps remain open; human usability and independent review remain pending.

### December 16 verification follow-up

The [readiness record](TEST_READINESS.md#december-16-verification) links both hosted runs and records the local complete rehearsal. Installation remains on hold at 95/103. The native origin compatibility matrix passed 18 synthetic workflows. Rollback under traffic and the isolated restore passed. The prior eight acceptance criteria remain open. The local VM installation was not accessed, modified or deployed. Live service signature coverage remains limited to configured policies and custom rules; human usability review, externally issued certificates and installed service recovery still need separate evidence.


## December 21 checkpoint

[Readiness checkpoint](TEST_READINESS.md#december-21-checkpoint--testable-scope) completed on the starting branch head and the new v0.1.0-dev.7 application with exit 2 (HOLD). The authenticated recovery path now checks and saves a replacement gateway port while paused. [Hosted CI](https://github.com/agit8or1/pr0tect/actions/runs/50816671077) passed, including the corrected port browser path and inactive restore. Strict evidence count remains 95/103 (64/66 web pilot, 31/37 additional). A dedicated capacity environment, independent review, native target labs and a human usability review remain necessary; optional firewall evidence is separate. No user VM or production changes.
