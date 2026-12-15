# December 21 testing checkpoint

[Managed features and remaining field work](MANAGED_ROADMAP.md)

**Beta.2 is available for isolated testing. Production remains on hold.** See the [beta guide](../BETA.md) and [managed settings](SETTINGS.md). The December 21 checkpoint remains a target for field evidence. Local checks cannot close the eight remaining criteria.

## Evidence as of December 15

| Scope | Complete implementation with automated and target lab evidence | Open |
| --- | ---: | ---: |
| Web pilot | 64 of 66 | 2 |
| Additional product tracks | 31 of 37 | 6 |
| All functions | 95 of 103 | 8 |

These counts require complete implementation, both types of test evidence and no open blocker. The [progress chart](../README.md#development-status) also awards partial credit. Neither measure grants deployment approval.

The December 15 [first-run browser rehearsal](WEB_SERVICES.md#reproduce-the-checks) exercised private setup, an enrollment correction, a failed connection, a busy listener port, monitoring and blocking on loopback. The [short capacity runs](CAPACITY.md#december-15-regression-check) missed performance targets. Human usability review remains open. No acceptance credit was added.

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

## Local engineering results

On December 15, the [rollback exercise](../scripts/recovery_load.py) recorded 2,602 observations per protocol with no lost observations or inspection gaps. The rollback completed in 88.412 ms for HTTP/1.1 and 711.425 ms for HTTP/2 on a shared runner. The [separate-host trials](CAPACITY.md#three-guest-capacity-runner) are still required.

The [worker interruption exercise](../scripts/worker_recovery_lab.py) ran 40 processes on nine available CPUs. Of 400 connections, 390 remained open and 10 reconnected. The replacement was ready in 401 ms. The pool reported 1,190 commits, zero rejections and zero write errors. Abrupt process loss can still cause an audit gap. The [policy exercise](../scripts/worker_contract_lab.py) also confirmed that the replacement enforced the pause and resumed. Neither exercise used a 40-vCPU VM.

The [client observation controls](MANAGED_ROADMAP.md#observe-client-traffic) passed a [Chromium exercise](../scripts/check_observation_ui.py) for both application views with isolated fixtures. These results do not establish Windows client authentication, session continuity or mailbox correctness. The outstanding evidence table remains unchanged.
