# December 21 testing checkpoint

**Hold installation.** The December 21, 2026 checkpoint is an isolated web rehearsal with a report of every unfinished roadmap item. It is not an installation authorization. Full functionality remains the installation criterion. A web rehearsal alone cannot meet that criterion.

## Evidence as of December 21

| Scope | Complete implementation with automated and target lab evidence | Open |
| --- | ---: | ---: |
| Web pilot | 64 of 66 | 2 |
| Additional product tracks | 31 of 37 | 6 |
| All functions | 95 of 103 | 8 |

These counts require complete implementation, both types of test evidence and no open blocker. The [progress chart](../README.md#development-status) also awards partial credit. Neither measure grants deployment approval.

The December 15 [first-run browser rehearsal](WEB_SERVICES.md#reproduce-the-checks) exercised private setup, an enrollment correction, a failed connection, a busy listener port, monitoring and blocking on loopback. The [short capacity runs](CAPACITY.md#december-15-regression-check) missed performance targets. Human usability review remains open. No acceptance credit was added.

December 16 checks covered the running and staged application revisions, missing launcher and unavailable rollback metadata. Browser tests covered the authenticated status page, hardware planning, first setup and service onboarding. Local [listener smoke results](WEB_SERVICES.md#december-16-listener-smoke) are closed-loop measurements without a paired inspection-off baseline. No new acceptance credit.

The web pilot still needs [dedicated capacity trials](CAPACITY.md) and [independent release review](RELEASE_REVIEW.md). Five of six short-run pairs missed a latency target. The dedicated test requires a four-vCPU gateway with 8 GiB of memory, a separate client and a separate origin. Independent review requires an assessor and trusted release and reviewer keys.

The [DNS lab](DNS.md) now covers exact name and type exceptions and large replies. See the [mail](MAIL.md) and [identity](IDENTITY_GATE.md) checks for the supported TLS and authentication boundaries. The [failover lab](AVAILABILITY.md) covers a local monitor pair. The [private listeners](TRANSPORT.md#private-service-listeners), [Clientst0r](CONNECT.md#native-psa-lab) and [Rem0te](REM0TE.md#native-state-verification) passed isolated checks. [SIP signaling](TRANSPORT.md#sip-signaling) passed four local calls. See the [native application checks](APPLICATION_LABS.md) and [offline firewall preview](FIREWALL_PREVIEW.md) for scope and limits. The [container check](CONTAINER.md#hosted-verification) covers the supported isolated HTTPS monitor only. See the [roadmap](../ROADMAP.md) for the exact protocol, integration, application and deployment requirements.

## Work sequence for the week

| Target | Check | Evidence needed |
| --- | --- | --- |
| Dec 14–15 | Inventory, wizard, monitoring and service dependencies | Reject circular relationships, preserve each monitor’s result, detect failures after maintenance and validate the report |
| Dec 16–17 | Web workflows and response | Exercise all six workflows on IIS, Apache and Nginx, rehearse a signed trial, confirm rollback and test a clean restore |
| Dec 18–19 | Performance and review | Compare paired latency results with the published budgets and record any missing target hardware or independent findings |
| Dec 20–21 | Candidate decision | Verify the exact candidate, rerun the rehearsal and publish the remaining criteria. Keep the installation hold if any function is missing |

These dates are planning targets. The schedule itself does not launch jobs or certify a release.

## Reproduce the check

From a source checkout, run the following read-only roadmap check with Python 3.12. It requires only the standard library.

```sh
python scripts/readiness.py
python scripts/readiness.py --json
```

On an isolated Linux development runner with the project's test dependencies already present, use the combined exercise.

```sh
python scripts/readiness.py --exercise --json
```

The exercise checks generated tracking files, verifies the local package inventory, runs the Python suite and exercises the signed trial, [rollback during traffic](CAPACITY.md#rollback-during-traffic), operations recovery, a timed HTTPS outage, DNS, mail, signed identity decisions and a short remote-access transport rehearsal. It uses synthetic fixtures and temporary state. Results go to standard output and test logs go to standard error. Review any skipped tests. The separate [verification workflow](../.github/workflows/verification.yml) covers server compatibility, container checks, browser checks, package reversal and a second restore runner. Neither command installs a service.

| Exit | Meaning |
| --- | --- |
| 2 | Hold. The report lists open criteria, even when local tests passed. |
| 1 | A test, build check or validation failed. Investigate before proceeding. |
| 0 | No open criteria found in the declared roadmap. Independent review of the actual evidence and explicit authorization are still required. |

## Web-server compatibility rehearsal

The separate hosted origins matrix runs six synthetic workflows against IIS on Windows and Apache and Nginx on Linux. It uses a temporary test identity, loopback bindings and disposable state, then removes those resources. For a development checkpoint, the existing repository workflow can be selected with the origins verification marker in a development-branch commit. Check each matrix job and its workflow result before recording compatibility. A skipped job confirms nothing about that server. These cases exercise the pilot gateway and onboarding fixture. The live Web services wizard has its own browser and socket checks. Passing one suite does not establish the other suite's coverage or equivalent protection on customer applications.

## December 16 verification

- Candidate [v0.1.0-dev.2](https://github.com/agit8or1/pr0tect/commit/4c8ac63d6a8f2f40f6bbaf89c3e97f1b390c28b7), pinned installer and package verified against their Git blobs and public downloads.
- Local readiness exercise completed with exit 2 (**HOLD**). Python discovery ran 399 tests with 391 passes, eight skips and zero failures. Signed trial, rollback, operations recovery, timed HTTPS outage, DNS, mail, identity, infrastructure and brief synthetic RD Gateway transport exercised successfully.
- [Pinned package CI](https://github.com/agit8or1/pr0tect/actions/runs/49813555574) passed. Hosted Python ran 399 tests with 392 passes, seven skips and zero failures. Browser onboarding, fresh install and private upgrade/reversal fixtures and second-runner restore passed.
- [Hosted origins matrix](https://github.com/agit8or1/pr0tect/actions/runs/49813847320) recorded **6 of 6** synthetic workflows each for Apache, Nginx and IIS. This is pilot gateway compatibility evidence, with no claim of native customer application or live RD Gateway interoperability.
- [Recovery regression](CAPACITY.md#december-16-recovery-regression) returned HTTP 200 after 9.188 ms and 543.768 ms, with zero losses or gaps at the measured rates. Dedicated capacity and independent review remain open.

## December 17 verification

- [Candidate v0.1.0-dev.3](https://github.com/agit8or1/pr0tect/commit/352a65c11c6be8840313b674a7d11a2c573a761d) adds the opt-in [basic request indicators](WEB_SERVICES.md#review-basic-request-indicators) to live services. New routes default to the pack on in monitoring mode. Existing routes do not change. Three limited request patterns and explicit unavailable-body counts are not general WAF or CVE coverage.
- Local readiness exercise completed with exit 2 (HOLD). Python discovery ran 404 tests with 396 passes, eight skips and zero failures. Signed trial, rollback under traffic, recovery, timed HTTPS outage, DNS, mail, identity, infrastructure and short synthetic RD Gateway transport exercises passed. Socket tests cover detection, monitoring, blocking before forwarding, restart and encrypted route restoration. Update tests refuse a candidate without declared saved-pack compatibility and preserve the launcher. Staged changes pause new service and selected rule edits.
- Local JavaScript rendering checks passed. The Chromium executable was missing on the local runner. [Hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50066557791) passed the full authenticated browser rehearsal, 404 Python tests (398 passes, six skips), fresh install and repair on a disposable systemd runner, private package upgrade/reversal and second-runner inactive restore. The systemd fixture verified enabled state, service-account isolation setting, private setup page, restart and API denial; it did not reboot the VM. The origins matrix was skipped today; December 16 results remain separate. Human usability review remains outstanding.
- [Four paired listener smoke runs](WEB_SERVICES.md#december-17-paired-indicator-smoke) verified 3,840 expected responses. The comparison isolates the basic pack setting, not the entire gateway inspection cost. Four hosted runs independently verified another 3,840 expected responses. All eight acceptance criteria below remain open; no installation is authorized.

## December 18 verification

- [Candidate v0.1.0-dev.4](https://github.com/agit8or1/pr0tect/commit/466d87b4118097392b4922caa4cc4fe3547d2d14) adds [persistent service pause and resume](WEB_SERVICES.md#pause-and-resume-a-service). Pausing closes the listener without deleting credentials or rules. A paused service stays inactive across restart and encrypted recovery; resume checks the destination and port, and failed checks or storage writes preserve the pause. The UI refuses to select an incompatible build.
- Targeted local socket tests passed (19), software update tests passed (19), dashboard Python tests passed (7) and JavaScript checks passed. A two-listener loopback rehearsal recorded 41 responses and zero errors on the other listener during pause and resume. Local measurements are shared-runner smoke evidence, not dedicated capacity evidence.
- Local readiness exercise completed with exit 2 (HOLD): 408 Python tests, 400 passes, eight skips, zero failures. The signed trial, rollback under traffic, operations restore, timed HTTPS outage, DNS, mail, identity, infrastructure and five-second synthetic RD Gateway transport exercises completed. The 113 application files and both downloaded installer pins match their Git blobs.
- [Hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50308000130) passed the authenticated browser fixture (first setup, correction, onboarding, pause, conflicting port on resume, successful retry and blocking), 408 Python tests (402 passes, six skips), disposable systemd enabled state, private login, restart and API authentication, and fresh/upgrade/reversal package checks. The local Chromium binary was unavailable; hosted Chromium supplies automated browser evidence, not human usability review. The optional origins matrix was skipped; December 16 evidence is unchanged. Second-runner isolated restore passed with no listeners activated. No acceptance credit or installation authorization.

## December 19 verification

- [Candidate v0.1.0-dev.5](https://github.com/agit8or1/pr0tect/commit/35092f634616897f6aba716f09022758f680c354) adds automatic live [destination health](WEB_SERVICES.md#destination-health) checks about once a minute, four scheduled probes at most, and explicit unknown, stale, failed, review and responding states. The dashboard distinguishes destination results from routed client traffic, and the Needs attention total excludes intentionally paused routes. Health checking never modifies rules or forwarding mode.
- Local socket tests (22), version (1), dashboard (7) and JavaScript rendering checks passed. A synthetic outage and recovery changed the destination status while the listener remained in blocking mode. A five-listener fixture stalled four probes, cancelled the queued fifth by pausing its route, and verified two expected client responses in 5.970 ms with zero errors. The local Chromium binary was missing, so hosted browser evidence is required. The local readiness exercise completed with exit 2 (HOLD): 411 Python tests, 403 passes, eight skips and zero failures. The signed trial, rollback under traffic, recovery, timed HTTPS outage, DNS, mail, identity, infrastructure and five-second synthetic RD Gateway transport exercises completed. All 113 pinned application files and both downloaded installer hashes match the public Git blobs.
- [Hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50492433664) passed the authenticated browser fixture (first-run correction, service onboarding, blocking, pause/resume, destination outage and automatic recovery), 411 Python tests (405 passes, six skips), disposable systemd installation, private login, restart and API authentication, package upgrade/reversal and second-runner inactive restore. The origins matrix was skipped; December 16 evidence is unchanged. Human usability review is still required.
- [Paired pilot capacity smoke](CAPACITY.md#december-19-regression-check) returned 4,160 expected responses, 260 requests/s in each of four intervals and no audit write losses. HTTP/1.1 met the added-latency limits in this short sample; HTTP/2 missed them. Dedicated target capacity remains open. No new acceptance credit or installation authorization.

## December 20 verification

- [Candidate v0.1.0-dev.6](https://github.com/agit8or1/pr0tect/commit/c61ef7d0c06aa9d1d3aaa987a9fbceea076018e5) adds [paused destination changes](WEB_SERVICES.md#change-a-paused-destination) with a connection check, durable save, explicit resume and rollback on errors. Public name, certificates, issuer, protocol, gateway port and protection settings stay unchanged. Local web socket tests (23) and dashboard JavaScript checks passed.
- The pilot gateway coalesces HTTP/2 response frames into bounded 64 KiB body batches while respecting peer flow control. In a controlled 256 KiB fixture, nonempty writes fell from 16 to four; the payload matched exactly. Three framing tests, nine session tests and ten gateway tests passed locally.
- [Paired capacity comparison](CAPACITY.md#december-20-bounded-http2-write-comparison) verified 49,920 responses across sixteen 12-second intervals at 260 requests/s and zero lost writes. All four baseline pairs and three of four candidate pairs met the short-run latency limits. The candidate's first HTTP/2 pair missed p99; fewer writes do not establish a latency improvement. Dedicated capacity remains open.
- Full local readiness completed with exit 2 (HOLD): 415 Python tests, 407 passes, eight skips and zero failures. Signed trial, rollback under traffic, operations recovery, timed HTTPS outage, DNS, mail, identity, infrastructure and five-second synthetic RD Gateway transport exercises completed. All 113 package files and both downloaded installer hashes were verified against their Git blobs. The local Chromium binary was absent.
- [Hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50635221302) passed the authenticated browser path (first-run correction, onboarding, blocking, pause, rejected destination edit, corrected save and explicit resume), 415 Python tests (409 passes, six skips), disposable systemd install/restart/authentication, private upgrade/reversal and second-runner inactive restore. The separate Apache, Nginx and IIS synthetic matrix passed all six workflows on each (18 of 18). That matrix excludes Windows integrated authentication, RD Gateway, WebSockets and HTTP/2. It does not verify native customer applications or the installed live web listener. Human usability review remains open. No acceptance credit, independent approval or installation authorization.

## December 21 checkpoint · testable scope

At the checkpoint the exact starting branch head was [8d6d0ef](https://github.com/agit8or1/pr0tect/commit/8d6d0efb76860bf463e3af7bb596f195d5a92fe4). The [previous CI](https://github.com/agit8or1/pr0tect/actions/runs/50636047325) passed. With pinned dependencies installed in a private test environment, `python scripts/readiness.py --exercise --json` completed with exit 2 (HOLD): 415 Python tests, 407 passed, eight skipped, zero failures; all listed standalone rehearsals completed. The shared-runner rollback fixture observed 2,602 records per protocol with zero losses or gaps, recovering HTTP/1.1 in 29.562 ms and HTTP/2 in 279.352 ms; this does not establish dedicated capacity. The latest native origins evidence remains December 20 (18 synthetic workflows).

The [v0.1.0-dev.7 source](https://github.com/agit8or1/pr0tect/commit/d786879f369d9c3e6455969cec0d04b2e543ad9f) adds [paused gateway port recovery](WEB_SERVICES.md#change-a-paused-gateway-port). Targeted local socket tests (24), dashboard (7), software (19) and offline JavaScript tests passed. A free port check is not a client access check. The browser fixture now covers an occupied port, corrected save while paused and explicit resume with unchanged blocking. Local Chromium lacked its executable; hosted browser verification is required. The full local candidate exercise completed with exit 2 (HOLD): 416 Python tests, 408 passed, eight skipped and zero failures, plus all standalone rehearsals. Its application and regression test bytes exactly match the published source; the published pin identities were verified separately. See the [JSON report](readiness-20261221.json). The report's `as_of` field is the last roadmap edit date, not the date of this exercise. All 113 package files and both downloaded installer hashes match the published Git blobs.

[Candidate hosted verification](https://github.com/agit8or1/pr0tect/actions/runs/50816671077) passed: 416 Python tests, 410 passed, six skipped, zero failures; first-run authentication, service onboarding, failed connection/correction, paused destination and occupied gateway port correction, explicit resume with blocking, private upgrade/reversal, disposable systemd enabled state/restart/API authentication and second-runner inactive restore. The origins matrix was not requested today; December 20's 18 synthetic workflows remain separate evidence. No reboot, native customer application or human usability claim.

The candidate rollback rehearsal recorded 2,602 observations per protocol, zero losses, zero gaps, 259.904 and 260.000 background requests/s and rollback to HTTP 200 in 8.972 ms (HTTP/1.1) and 16.807 ms (HTTP/2). The isolated hosted live-listener smoke checked 3,840 responses (3,520 forwarded and 320 denied) in four eight-client intervals. Fresh upstream sessions measured 380.65 and 374.44 requests/s; bounded reuse measured 1,861.08 and 1,667.48 requests/s with the basic pack off/on respectively. These are shared-runner smoke measurements, not the dedicated 200-connection 15-minute paired pilot capacity target. No new acceptance credit.

The strict roadmap gate remains **HOLD** (95 of 103 criteria verified, eight open). Continue isolated development and testing only; defer installation and production traffic. The following scopes are distinct:

| Scope | What the isolated tests can establish | What they cannot establish |
| --- | --- | --- |
| Installed web dashboard fixture | Private first-run setup, MFA, empty live counts, failed connection and correction, private HTTP/1.1 monitoring/blocking, rules, source controls, destination health, certificate replacement, pause/recovery and saved route state | Internet-facing operation, user usability, comprehensive signature/CVE coverage or actual application correctness |
| Pilot HTTPS gateway | HTTP/1.1 and HTTP/2, synthetic route workflows, signed trial/rollback, audit, health and operations recovery | Production capacity; the installed Web services listener is a separate HTTP/1.1 implementation |
| Hosted disposable package and origins matrix | Clean systemd fixture, authentication, restart, package upgrade/reversal, inactive second-runner restore; six synthetic workflows per IIS, Apache and Nginx when the matrix runs | Reboot, native hypervisor provisioning, native Exchange/RD Gateway, Windows integrated authentication or customer traffic |
| Additional standalone labs | Synthetic DNS UDP/TCP, mail TLS/metadata, signed identity decisions, infrastructure and brief RD Gateway transport; other existing local protocol and application tests in Python discovery | Full native interoperability or inspection of opaque encrypted payloads |
| Optional integration labs | Self-contained preview contracts and synthetic fixtures, not required for runtime or standard tests | Native OPNsense and pfSense rejection, expiry and rollback; other untested native integration behavior |

Human review must still test the first-time administrator's understanding of public DNS name versus private destination, selection of the correct certificate files, gateway port and client routing, monitoring versus blocking and a normal client request through the listener. Automated browser results do not replace that review. No shell is needed for the ordinary first-run browser path after the private setup link is issued.

## Outstanding acceptance evidence

| Item | Remaining evidence |
| --- | --- |
| P6-05 | [Dedicated capacity](CAPACITY.md) with separate client and origin, 15-minute paired trials and recovery measured under load |
| P6-08 | [Independent assessment](RELEASE_REVIEW.md) of the pinned application, signed findings and durable trust anchors |
| F1-03 and F7-04 | A disposable Windows RD Gateway and supported client. Verify actual HTTPS and optional UDP paths, interruption, client reconnection and long sessions separately. The [five-minute rehearsal](TRANSPORT.md#rd-gateway-transport-rehearsal) covers synthetic transports only. |
| F4-06 | Separate OPNsense and pfSense test instances to compare real rejection, expiration and rollback with [local previews](FIREWALL_PREVIEW.md) |
| F5-01 | Independent clean provisioning and [two-guest recovery](TEST_INSTALL.md#two-guest-recovery-rehearsal) on Proxmox, Hyper-V and VMware |
| F5-05 | [Worker scaling and recovery](WORKERS.md) on a VM with at least 40 vCPUs |
| F7-03 | An isolated Exchange environment for version-specific webmail, Autodiscover and synchronization checks |

The December 14 standalone rehearsal ran both HTTP rollback exercises with 2,602 observations per protocol. Neither recorded lost requests or audit gaps. The health fixture recorded a failure after maintenance and a recovery 60 seconds later. These are shared-runner results and do not satisfy P6-05.

## December 22 continuation

The [starting branch head](https://github.com/agit8or1/pr0tect/commit/e9bef15e4d30728cda4fe5692cbcefc8845e095d) and [December 21 CI](https://github.com/agit8or1/pr0tect/actions/runs/50817767201) were checked before development. The [v0.1.0-dev.8 candidate](https://github.com/agit8or1/pr0tect/commit/317dd08247c3ee777e217e039ea0a894ff64db1f) adds [Verify client traffic](WEB_SERVICES.md#verify-client-traffic) to active web services. The observation reads current authenticated counters only; it distinguishes destination checks, client traffic, policy denials, failed status reads and listener restarts. It does not change DNS, firewall rules or protection, or send a test request. Concurrent traffic and in-flight requests prevent attributing counts to a particular client.

Targeted local socket (24), dashboard (7) and offline JavaScript tests passed. The short eight-client listener smoke checked four intervals of 960 accepted requests, 880 relayed and 80 denied each, with no unexpected responses or origin calls. It measured 277.53/252.44 requests/s with fresh upstream connections and 1445.45/1189.09 with reuse, basic indicator pack off/on respectively. This is shared-runner evidence, not P6-05. The browser fixture now exercises zero baseline, live client requests, refused status refresh/retry, denial counts and reset after restarting a listener. Local Chromium was unavailable. The initial hosted exercise reached the new plain HTTP observation, but the fixture selected by hostname shared with the HTTPS route. It has been corrected to select the protocol and port of the exact listener; repeat hosted verification is required. The candidate file table and review subject match the local pinned package. No additional acceptance credit, independent approval or installation authorization.

The [corrected hosted browser fixture](https://github.com/agit8or1/pr0tect/actions/runs/51068530751/job/157682809802) passed. It exercised the first-run authentication and connection correction path, the new observation with automatic updates and recovery from a refused status read, a policy denial, and a restarted plain listener followed by a fresh observation. The hosted live-listener smoke checked the same 3,840 responses and accepted counters: 376.40/370.75 requests/s fresh and 1835.19/1598.27 reused, pack off/on respectively. Human usability review and native client routing remain unverified.

The full local candidate exercise completed with exit 2 (HOLD): 416 Python tests, 408 passed, eight skipped, zero failures, and every listed standalone rehearsal completed. Its application and package identity exactly match the published candidate; while the local exercise was running, the browser-only fixture was corrected and then verified in the hosted run above. The [JSON report](readiness-20261222.json) records the eight open criteria; its `as_of` value is the roadmap edit date. The local rollback rehearsal measured 2,602 observations per protocol, zero losses or audit gaps, and rollback to HTTP 200 in 254.346 ms (HTTP/1.1) and 733.325 ms (HTTP/2). It shares runner resources, so these timings do not qualify for dedicated capacity acceptance. All 113 application files, the package script and service installer bytes were checked against their Git blobs and pinned hashes.

[Full candidate CI](https://github.com/agit8or1/pr0tect/actions/runs/51068530751) succeeded: 416 Python tests, 410 passed, six skipped, zero failures; verified private upgrade and reversal, disposable systemd enabled state/restart/API authentication, offline dashboard, and inactive second-runner restore. The origins matrix was skipped rather than counted as new native evidence. The initial ambiguous browser selector was corrected without changing application bytes or package identity. No real customer traffic or human usability review occurred.

The strict gate is unchanged: **95 of 103 criteria have complete recorded evidence, eight open; installation and any production traffic remain on hold.** All independent approval fields remain pending. The December 21 testable-scope table still applies, with the addition of client observation to the installed web dashboard fixture. Optional firewall native evidence remains separate and is not a dependency of pr0tect.

## December 23 continuation

The [starting branch](https://github.com/agit8or1/pr0tect/commit/28b86a8760db258c4bc49a50844204aef2b8df4c) and [previous CI](https://github.com/agit8or1/pr0tect/actions/runs/51070031815) were checked; the latter succeeded. The [v0.1.0-dev.9 candidate](https://github.com/agit8or1/pr0tect/commit/233c42515c07122386000d396f9a81a6687a1d70) improves the first-run Add service path: verify the gateway port before contacting the destination, without listening or reserving it; check again at activation; release unused reviews on Edit settings, Cancel review or ordinary navigation; enforce monotonic expiry even if cleanup is delayed. The review shows that port availability is not client reachability. No client traffic or DNS/firewall settings are changed by the check or cancellation.

Targeted local web socket tests (26), dashboard tests (7), syntax and offline JavaScript checks passed. The socket test covers an occupied gateway port without an origin call, an available-but-not-listening port, a race at activation, successful retry, review slot limits, cancellation, delayed expiry and protection remaining intact. The hosted browser fixture adds occupied-port correction, edit/cancel acknowledgement, a failed cancellation acknowledgement with retry and a busy-port race. The first hosted exercise reached successful edit/cancellation and then read text from the previous hidden review before the replacement check completed. The fixture now waits for the new panel to be visible; repeat hosted verification is required.

The [capacity smoke](CAPACITY.md#december-23-regression-check) recorded 4,160 exact responses at 260 requests/s and no lost audit writes. HTTP/1.1 JSON p99 added 36.946 ms and exceeded the short-run limit. HTTP/2 met the limits in this one pair. Local eight-client live HTTPS smoke separately verified 3,840 responses, fresh/reuse rates of 213.65/211.02 and 1265.31/1148.19 requests/s with the basic pack off/on. These are shared-runner observations, not dedicated target results. No new acceptance credit or independent approval. The installation hold stays in place.

The [corrected hosted browser fixture](https://github.com/agit8or1/pr0tect/actions/runs/51348154175/job/158636519143) passed first setup, failed destination correction, early port conflict without a probe, review cancellation with preserved form inputs, an aborted cancellation acknowledgement, retry and a second port conflict at activation, followed by a successful start and client traffic verification. The first failure was a fixture visibility race, not a verified application failure; the application bytes and package pins did not change for the correction. Local Chromium's executable was missing. The hosted eight-client listener smoke verified 3,840 expected responses; rates were 471.32/462.71 (fresh) and 2289.21/2070.87 (reused), basic pack off/on respectively.

The full local `scripts/readiness.py --exercise --json` returned exit 2 (HOLD), with **418 Python tests, 410 passed, eight skipped, zero failures**, and all listed standalone rehearsals completed. The [JSON report](readiness-20261223.json) records the eight open criteria. Its `as_of` field is the last roadmap edit date. All 113 application files and both installer scripts matched the Git blobs and pinned hashes. The local exercise ran while the browser-only fixture was corrected; hosted browser verification covers that correction.

The rollback smoke under background load observed 2,602 requests per protocol, zero losses or gaps, and a return to HTTP 200 in 693.123 ms (HTTP/1.1) or 988.417 ms (HTTP/2). The shared runner achieved only 225.519 and 206.311 background requests/s respectively, below the sustained 250 requests/s target, despite meeting the local rollback time budget. These are limitations, not target-lab passes.

[Full candidate CI](https://github.com/agit8or1/pr0tect/actions/runs/51348154175) succeeded: 418 Python tests, 412 passed, six skipped and zero failures; private upgrade and reversal, disposable systemd enabled state/restart/API authentication, offline dashboard and inactive second-runner restore passed. The native origins matrix was skipped. Browser automation is not an independent human usability review.

The strict gate remains **95 of 103 criteria verified, eight open**. The testable scope is unchanged from December 21 plus the December 22 client observation and December 23 connection-review safeguards. Independent review, dedicated capacity, native interoperability, hypervisor provisioning and human usability remain open. Optional firewall native evidence is separate. Administrators still need to identify the public DNS name, private destination, port and certificate trust, arrange isolated test routing and verify normal workflows; the bind check does not do those tasks. No installation or production traffic is authorized.


## December 24 continuation

The [starting branch](https://github.com/agit8or1/pr0tect/commit/c8a8a969bd750467febe47d4b31fb1b30af72dff) and [previous CI](https://github.com/agit8or1/pr0tect/actions/runs/51349407689) were checked; that run succeeded. The [v0.1.0-dev.10 candidate](https://github.com/agit8or1/pr0tect/commit/f97b6d57e3a40b5c56956db7060fa937808592f6) closes a web-service recovery gap: a paused HTTPS service may keep its destination trust (default), replace it with verified public certificates from a private CA or explicitly use the system trust store. The gateway identity, port and policies do not change. A failed check or database write leaves the old configuration intact. The service remains paused until the administrator resumes it. No DNS/firewall changes or certificate-verification bypass are introduced.

Targeted local socket tests (27), dashboard tests (7), syntax and offline JavaScript checks passed. The synthetic IPv4/TLS fixture verifies an actual rotated CA, a wrong issuer and hostname, rejection of non-CA and private-key material, a failed database write, a successful save, offline encrypted recovery of the paused route and successful resumption with the old client-facing certificate and intact policy. The system-store choice is separately tested using a disposable trust store, not a modification to the host store. The browser fixture now exercises wrong-CA correction and preserves the destination form. The initial hosted browser exercise reached the advanced trust section, but the fixture's exact-label selector on the nested select did not resolve; the fixture now selects the unique control by its stable ID and checks visibility. Repeat hosted browser and full readiness verification are pending. Application bytes and package pins are unchanged.

The strict gate remains **95 of 103 criteria verified, eight open**. No new native target or independent review evidence is claimed. The installation hold and December 21 scope table still apply, with the additional web recovery fixtures above. Optional firewall evidence is not a runtime dependency. Human review must still verify that first-time administrators can identify the correct CA material and distinguish destination trust from the client-facing certificate.
