# Gateway capacity with 200 TLS connections

[Development status](../README.md#development-status) · [Pilot targets](PILOT.md#initial-performance-and-recovery-targets) · [Raw measurements](session-capacity.jsonl) · [Tested source](https://github.com/agit8or1/pr0tect/commit/4b3eb0b874f0bff47324375b0606d98066108b5e) · [First preflight](OPERATIONS.md#capacity-preflight)

**Capacity remains open.** All 12 short trials sustained at least 250 requests per second, but only the second HTTP/1.1 pair met all four added-latency limits. All three HTTP/2 pairs exceeded the limits. The largest difference was 267.125 ms at the 99th percentile for JSON submissions in the second HTTP/2 pair.

![Short paired trials with 200 TLS connections. Five pairs exceeded a latency limit.](session-capacity.svg)

| Check | Short-run result | Target |
| --- | --- | --- |
| Throughput with inspection | 259.967–260.000 requests/s | At least 250 requests/s |
| Responses | All 93,600 had the expected status and body | No unexpected changes |
| Inspection | 46,800 checked, zero gaps with inspection on | No skipped inspections |
| Audit | 93,600 committed observations, zero write losses | Every request recorded before the final count |
| Resources across all runs | Highest average CPU 20.47%, peak RSS 376.6 MiB | At most 75% CPU and 4 GiB RSS |
| Added latency | One of six pairs within budget | All pairs within +5 ms at p95 and +15 ms at p99 |

See the [separate two-CPU exercise](SIZING.md#compact-workload-evidence) for the smaller 40-connection workload and [sizing assumptions](SIZING.md#reading-the-result) for larger VMs.

## Paired differences

Rates are requests per second. Each latency column subtracts the baseline percentile from the inspection percentile in milliseconds. A negative number means that percentile was faster with inspection. The [comparison checks](../scripts/test_capacity_report.py) reconcile the chart and tables with the raw data.

| Protocol / trial | Rate off | Rate on | Read p95 | JSON p95 | Read p99 | JSON p99 | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1  /  1 | 260.000 | 259.997 | +9.463 | -2.636 | -87.817 | -94.745 | Miss |
| HTTP/1.1  /  2 | 260.000 | 259.981 | -24.111 | -27.129 | -39.153 | -48.373 | Met |
| HTTP/1.1  /  3 | 260.000 | 260.000 | +29.098 | +30.571 | +70.345 | +56.654 | Miss |
| HTTP/2  /  1 | 259.999 | 259.994 | +20.487 | +28.188 | +29.080 | +30.791 | Miss |
| HTTP/2  /  2 | 260.000 | 259.986 | +167.126 | +176.167 | +263.096 | +267.125 | Miss |
| HTTP/2  /  3 | 260.000 | 259.967 | +56.970 | +51.953 | +99.977 | +102.696 | Miss |

## Absolute timings

Each timing cell shows p50 / p95 / p99 in milliseconds. CPU is the process average as a percentage of four CPUs. RSS is the gateway process high-water mark in MiB, including warm-up.

| Protocol / trial | Inspection | Read | JSON | Upload | CPU | RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1  /  1 | Off | 3.684 / 55.076 / 204.924 | 3.400 / 59.045 / 203.050 | 12.291 / 77.392 / 262.286 | 16.85% | 376.6 |
| HTTP/1.1  /  1 | On | 3.997 / 64.539 / 117.107 | 3.652 / 56.409 / 108.305 | 11.854 / 91.229 / 172.908 | 17.96% | 374.6 |
| HTTP/1.1  /  2 | Off | 3.723 / 44.332 / 92.753 | 3.537 / 45.251 / 97.982 | 11.387 / 64.529 / 144.527 | 16.97% | 374.8 |
| HTTP/1.1  /  2 | On | 3.331 / 20.221 / 53.600 | 3.151 / 18.122 / 49.609 | 11.560 / 37.002 / 88.001 | 16.50% | 374.0 |
| HTTP/1.1  /  3 | Off | 2.945 / 12.418 / 22.555 | 2.915 / 10.205 / 25.756 | 10.062 / 25.842 / 40.643 | 15.57% | 372.3 |
| HTTP/1.1  /  3 | On | 3.851 / 41.516 / 92.900 | 3.593 / 40.776 / 82.410 | 13.805 / 51.157 / 116.406 | 17.45% | 374.7 |
| HTTP/2  /  1 | Off | 4.518 / 38.643 / 74.395 | 3.944 / 33.205 / 65.655 | 17.382 / 84.840 / 160.788 | 17.64% | 327.5 |
| HTTP/2  /  1 | On | 6.751 / 59.130 / 103.475 | 5.641 / 61.393 / 96.446 | 20.898 / 109.790 / 195.736 | 20.44% | 328.7 |
| HTTP/2  /  2 | Off | 4.199 / 20.406 / 51.162 | 3.843 / 17.867 / 49.550 | 17.149 / 45.175 / 92.279 | 17.95% | 329.4 |
| HTTP/2  /  2 | On | 5.314 / 187.532 / 314.258 | 4.566 / 194.034 / 316.675 | 17.577 / 383.796 / 598.645 | 19.10% | 328.5 |
| HTTP/2  /  3 | Off | 4.269 / 32.249 / 94.206 | 3.935 / 35.994 / 85.525 | 16.239 / 63.500 / 173.627 | 18.14% | 327.3 |
| HTTP/2  /  3 | On | 7.190 / 89.219 / 194.183 | 5.483 / 87.947 / 188.221 | 22.038 / 172.512 / 391.407 | 20.47% | 329.6 |

## How the measurements were made

On December 13, 2026, the [lab driver](../scripts/capacity_lab.py) ran three pairs per client protocol. Each run opened 200 TLS connections and made a read on each, warmed up for 10 seconds, then scheduled 7,800 requests over 30 seconds. Each connection handled one request at a time. All 200 remained open through measurement. HTTP/2 used sequential streams. Each client connection had its own verified HTTP/1.1 TLS session to the synthetic origin. Connection setup time is excluded.

Each run included 6,240 reads, 1,170 JSON submissions of 8 KiB and 390 uncompressed uploads of 256 KiB. The upload route alone permitted a 256 KiB inspection budget. Inspection on means monitor-mode metadata checks with no blocking. The baseline replaced only the inspector and counted every intentional skip as a gap. Both configurations used the same file-backed SQLite audit writer with WAL and FULL synchronization. The driver counted committed events separately from the rolling history of 1,000 events. Response completion can precede the audit commit.

The client scheduled 260 requests per second to leave room for the last responses to finish. Rates divide the entire count by the longer of the scheduled interval and actual time through the last reply. The raw `on_time` field counts responses received within the 30-second interval. Timings run from scheduled dispatch to the checked response, so they include any delay in starting a request. The raw `start_lag_ms` field records the client's p50, p95 and p99 dispatch delays. Timings use nearest-rank percentiles.

The gateway, client and synthetic origin ran in three processes on a shared AMD EPYC 9V74 host with Debian 13, Linux 6.18.64, Python 3.12.16 and OpenSSL 3.5.9. CPU affinity assigned CPUs 0–3 to the gateway, 4 to the origin and 5–8 to the client. The gateway had an 8 GiB virtual address space limit. Other users of the host, storage and scheduler were uncontrolled. The [raw file](session-capacity.jsonl) records source and rule hashes, environment and all runs in execution order. Each pair used a fresh workspace per configuration. Pair 2 ran inspection first for each protocol.

## Timing diagnostics

A [separate instrumented exercise](../scripts/capacity_profile.py) verified 20,800 more responses on the same shared host. It repeated the 200-connection workload for 20 seconds per configuration after a five-second warm-up, with the baseline first for each protocol. Each result contains 5,200 measured requests. The [four records](capacity-profile.jsonl) are excluded from the original comparison because timing instrumentation changes the workload.

Values are p99 milliseconds across all request types except the last column, which gives the longest observed garbage collection (GC) pause. “None” means the callback observed no collection during measurement.

| Protocol | Inspection | Dispatch lag | Inspector | Upstream | Audit | Loop delay | Longest GC |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | Off | 11.841 | 0.031 | 126.125 | 251.922 | 31.930 | 39.115 |
| HTTP/1.1 | On | 17.020 | 0.515 | 35.316 | 66.593 | 25.298 | None |
| HTTP/2 | Off | 45.898 | 0.033 | 70.729 | 113.993 | 36.984 | 10.064 |
| HTTP/2 | On | 14.580 | 0.604 | 38.123 | 65.482 | 22.522 | 9.643 |

Dispatch lag measures the client starting late. The inspector timing covers the metadata check or its baseline substitute. Upstream time starts after inspection and includes the round trip, response parsing and time waiting to resume on the gateway. Audit time covers queuing through commit acknowledgement after response handling. It may delay the next request on that connection. Loop delay measures how late the gateway resumed a 10 ms timer. These intervals overlap and their percentiles cannot be added.

With inspection enabled, the p99 for the inspector itself was 0.515 ms on HTTP/1.1 and 0.604 ms on HTTP/2. Upstream, audit and scheduling delays were much larger in both modes. The longest observed loop delay was 302.502 ms with HTTP/1.1 inspection disabled. The four runs point to delays outside the synchronous metadata check. They cannot identify the cause of earlier latency spikes or rule out indirect costs of inspection.

## Open findings

The gateway maintainer needs to repeat these measurements with isolated resources and correlate late responses with upstream, scheduler and disk timings. Both baseline and inspection times varied. A difference between two runs cannot establish which component caused it. Repeat the [target exercise](PILOT.md#initial-performance-and-recovery-targets) with a dedicated four-vCPU, 8 GiB gateway, separate client and origin, five minutes of warm-up and three 15-minute trials per configuration. The short run earns no target-lab or pilot approval.

[Rollback through the next successful request](TRIAL.md#acceptance-record) took 23.50 ms in a separate unloaded exercise. The [isolated database restore](OPERATIONS.md#backup-and-recovery) took 4.95 ms on a second VM. A [short rollback test](#rollback-during-traffic) now covers concurrent requests. Dedicated sustained load and a full host rebuild still need measurement.

## December 14 regression check

The [current application](https://github.com/agit8or1/pr0tect/commit/eba0d4403997104763ee1684864139303c649c53) completed a [four-run smoke check](capacity-smoke-20261214.jsonl) on a shared Linux host. The gateway used four assigned CPUs, the upstream one and the client four. Each run warmed for two seconds and measured four seconds with 200 TLS connections. All four runs delivered 1,040 expected responses at 260 requests per second. Every request had an audit record. With inspection enabled, all 2,080 requests were checked without gaps.

The table gives inspection-on minus inspection-off latency in milliseconds. Each row represents just one pair. These short samples cannot clear the earlier misses or replace the dedicated trials.

| Protocol | Read p95 | JSON p95 | Read p99 | JSON p99 |
| --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 | +0.230 | +0.907 | +0.364 | −2.341 |
| HTTP/2 | −0.172 | +0.043 | −0.693 | −11.051 |

Reproduce from the repository root with `PYTHONPATH=. python scripts/capacity_lab.py --profile smoke`.


## Rollback during traffic

On December 14, 2026 the [signed trial rehearsal](../scripts/recovery_load.py) restored a previously allowed POST while 199 background TLS connections remained open. The last gateway slot served one HTTP/1.1 control request at a time. The background clients used the protocol in the first column. The test ran in a single event loop on a shared Linux host with a synthetic origin, so the two runs cannot establish a protocol speed difference.

| Background | Connections | Responses | Responses/s | Audit records | Lost | Gaps | Rollback to HTTP 200 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 199 | 2,600 | 259.988 | 2,602 | 0 | 0 | 114.472 ms |
| HTTP/2 | 199 | 2,600 | 259.819 | 2,602 | 0 | 0 | 13.403 ms |

The test waits for the two initial monitor observations to commit before approval. It verifies the denial, warms the background workload for two seconds and measures ten seconds at 260 offered requests per second. After at least 1,300 observations it verifies HTTP 403 again, waits for the control connection to close, then measures from the local rollback call through the first HTTP 200 and correct response body. The control uses a fresh TLS connection. Both runs quarantined the trial and continued to serve the background workload. Audit counts include the two measured control requests.

The [observations](rollback-load.jsonl) include the committed counts before and after rollback. Both times were within the 30-second recovery budget in this exercise. This does not verify full host recovery, the dedicated 200-connection capacity target or behavior during a network partition.

Reproduce with `PYTHONPATH=. python scripts/recovery_load.py`. The [readiness exercise](TEST_READINESS.md) runs this check as well.

## Timing the slowest requests

The [instrumented run](capacity-tail.jsonl) on December 14, 2026 matched 20,800 client observations to gateway records. Four runs each used 200 persistent TLS connections with a five-second warm-up and 20 seconds of measurement. The client offered 260 requests/s. The gateway had four assigned CPUs, the origin one and the client four on the same Linux host. All 10,400 inspection-enabled decisions completed without gaps. No audit writes were lost.

The [profiler](../scripts/capacity_profile.py) uses a shared monotonic clock, local socket and request order. Each connection carries only one outstanding request. The [matcher](../scripts/capacity_tail.py) rejects missing or misordered records. It discards individual timings and socket identifiers after aggregation. This is a diagnostic run, separate from the uninstrumented comparison.

The table shows mean milliseconds within the slowest 1% of each request type, rounding the number of requests up. These are means of selected requests, distinct from p99. Dispatch lag measures how late the client started. Time before inspection includes request transfer and parsing. Upstream includes forwarding and waiting for the origin. Other time includes response delivery and remaining gateway work.

| Protocol | Inspection | Request | Slowest | Total | Dispatch lag | Before inspection | Inspector | Upstream | Other | Prior audit overlap | Timer overlap |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | Off | read | 42 | 14.842 | 0.702 | 8.944 | 0.003 | 4.793 | 0.399 | 0.000 | 8.313 |
| HTTP/1.1 | Off | json | 8 | 17.109 | 1.267 | 11.608 | 0.004 | 3.134 | 1.095 | 0.000 | 9.668 |
| HTTP/1.1 | Off | upload | 3 | 26.131 | 1.015 | 9.470 | 0.004 | 11.706 | 3.936 | 0.000 | 9.178 |
| HTTP/1.1 | On | read | 42 | 31.422 | 9.629 | 14.541 | 0.042 | 6.850 | 0.360 | 0.000 | 15.699 |
| HTTP/1.1 | On | json | 8 | 33.772 | 9.962 | 14.755 | 0.106 | 8.688 | 0.261 | 0.000 | 14.158 |
| HTTP/1.1 | On | upload | 3 | 42.829 | 4.382 | 13.857 | 0.017 | 22.848 | 1.725 | 0.000 | 23.979 |
| HTTP/2 | Off | read | 42 | 18.290 | 0.985 | 9.129 | 0.004 | 6.347 | 1.825 | 0.000 | 9.913 |
| HTTP/2 | Off | json | 8 | 23.077 | 2.574 | 14.299 | 0.017 | 5.506 | 0.682 | 0.000 | 15.072 |
| HTTP/2 | Off | upload | 3 | 45.693 | 0.555 | 18.682 | 0.004 | 21.069 | 5.382 | 0.000 | 24.522 |
| HTTP/2 | On | read | 42 | 14.677 | 2.869 | 5.404 | 0.025 | 4.691 | 1.687 | 0.000 | 4.280 |
| HTTP/2 | On | json | 8 | 20.243 | 3.446 | 9.967 | 0.410 | 5.331 | 1.089 | 0.000 | 7.892 |
| HTTP/2 | On | upload | 3 | 34.456 | 8.822 | 11.186 | 0.028 | 11.795 | 2.625 | 0.000 | 7.770 |

For the slowest inspected reads, the inspector itself averaged 0.042 ms on HTTP/1.1 and 0.025 ms on HTTP/2. The same requests averaged 31.422 ms and 14.677 ms end to end. In these samples, waiting before inspection and for the origin took more time than the inspector. No selected request overlapped its own connection’s previous audit commit. This does not exclude disk contention or indirect inspection costs elsewhere. Keep inspection and audit durability enabled while repeating measurements on dedicated hardware.

The last two columns overlap the other measurements. Prior audit overlap counts time waiting on the previous request's audit receipt on the same connection after client dispatch. Timer overlap counts time coincident with a gateway timer waking at least two milliseconds late. It can include normal work or scheduling delays and cannot establish a cause. The two columns must not be added to total latency.

Reproduce with `PYTHONPATH=. python scripts/capacity_profile.py` on an isolated Linux runner with sufficient CPUs. Use `python scripts/timing_report.py` to reconcile the published tables. Instrumentation adds overhead. The original dedicated capacity requirements still apply.

## Three-guest capacity runner

Use [distributed_capacity.py](../scripts/distributed_capacity.py) on three disposable Linux guests in a private, isolated test network. This measures the pilot inspection engine, verified origin transport and SQLite audit writer. It does not measure the installed ModSecurity listener, change production rules or exercise a real application. The origin responds only to the fixed synthetic workflows. No destination URL or origin credentials are accepted.

| Role | Preparation |
| --- | --- |
| Client | Run the command here. Provide enough CPU for 200 persistent clients. Verify SSH host keys independently and configure noninteractive key authentication to both other guests. |
| Gateway | Allocate four vCPUs and 8 GiB of RAM. Permit TCP 18443 only from the client. Leave the CPU allocation visible to the guest. |
| Origin | Permit TCP 19443 only from the gateway. Use a dedicated guest with spare capacity. |

Use unprivileged accounts. Both workers need SSH from the client. The runner uses the SSH account selected by the client's existing configuration for each private IPv4 address. It refuses interactive authentication and unknown host keys. It requests no forwarding. The client starts worker processes over SSH. The measured requests travel directly between the guests over two separate mutually authenticated TLS connections. Keys are generated per trial and held in temporary private files. Keep the guests isolated and discard them after the run.

Place a clean, matching Git checkout at `$HOME/pr0tect` on all three machines. Use the same Python 3.12 patch level and OpenSSL version. In each checkout create the environment once.

```bash
cd "$HOME/pr0tect"
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
```

On the client, supply the two VM addresses interactively. Use a new private output directory for every capture.

```bash
cd "$HOME/pr0tect"
read -rp 'Gateway private IPv4: ' gateway
read -rp 'Origin private IPv4: ' origin
.venv/bin/python -EsB -m scripts.distributed_capacity smoke "$HOME/pr0tect-smoke" --gateway "$gateway" --origin "$origin"
```

Check that all four trials completed before using the same shell for the longer comparison.

```bash
.venv/bin/python -EsB -m scripts.distributed_capacity full "$HOME/pr0tect-full" --gateway "$gateway" --origin "$origin"
```

The runner compares fresh per-run hashes of Linux boot IDs to reject repeated guests. These identifiers and the destination addresses are omitted from reports. Retain the independent hypervisor allocation and isolation records for review. The memory check allows 7 or 8 whole GiB visible after rounding and guest overhead. Software checks cover the package inventory, pinned dependencies, rules and measurement scripts. A worker restart, unexpected response, lost audit event or incomplete trial prevents a completed report.

| Profile | Warm-up per trial | Measurement per trial | Total trials |
| --- | ---: | ---: | ---: |
| `smoke` | 2 s | 4 s | 4 |
| `short` | 10 s | 30 s | 12 |
| `full` | 300 s | 900 s | 12 |

Allow over four hours for a full run. Both client protocols use 200 connections with 260 requests scheduled per second. The second pair reverses the order. Each trial starts a fresh gateway process. The baseline intentionally skips inspection and counts every skip. Monitoring requires zero gaps. Audit commits and response bodies are checked before accepting a trial.

Keep `capacity.jsonl` and `report.json` together. Compare the SHA-256 of the raw file with the report. Read the three latency percentiles for reads, JSON and uploads, together with dispatch lag and completion rate. Short and full reports include pairwise p95 and p99 differences and require throughput, memory and CPU limits on both sides of each pair. A successful process exit means the capture completed. Check `all_pairs_met` separately. Incomplete output remains available for diagnosis. Preserve failed results and never combine fragments from different runs.

For local development, `.venv/bin/python -EsB -m scripts.distributed_capacity smoke "$HOME/pr0tect-local" --loopback` uses three processes on one Linux host. It can only perform a smoke check. Neither a local result nor the full report automatically changes readiness or approves deployment. Dedicated hardware evidence and [rollback during traffic](#rollback-during-traffic) still require review.

### Signed rollback on the same hosts

The full three-guest run automatically uses a fresh signed monitoring trial before each protocol's capacity pairs. The test identities are disposable and only control the synthetic fixture. Both transports use their own protocol for the control request. The initial GET and POST must pass before the signed rule is promoted. The POST must then receive HTTP 403. While 199 connections deliver the fixed background load, the runner checks the denial again, requests rollback and verifies the original HTTP 200 body. It checks quarantine and subsequent audit commits before accepting the result. The single expected denial appears as one error in each recovery record.

Short and full recovery windows last 45 seconds. The shorter local smoke window lasts 10 seconds. Use `--recovery` to include the recovery exercise with `short` or `smoke`. For example, from a prepared checkout on one isolated Linux machine, run the following with an unused output directory.

```bash
.venv/bin/python -EsB -m scripts.distributed_capacity smoke "$HOME/pr0tect-recovery-smoke" --loopback --recovery
```

Keep both `recovery-http-1.1.json` and `recovery-h2.json` with the original capacity report. Timing includes the control-channel round trip, a new TLS connection and the verified restored response. A timeout or incomplete sequence interrupts the run and leaves partial files for diagnosis.

- `throughput_misses` lists every capacity trial below 250 requests per second, including the baseline.
- `recovery_limits_met` requires both rollback times within 30 seconds and both background rates at or above 250 requests per second.
- `combined_limits_met` requires the full three-guest profile, all six passing pairs and both passing recovery exercises. It stays false for local checks. A pass still requires independent review of the hardware and evidence.

The December 15 development run on a shared nine-CPU host restored HTTP/1.1 in 31.478 ms and HTTP/2 in 1,190.968 ms. Both runs committed 2,602 observations without missing inspections or lost events. The separate monitored HTTP/2 smoke trial sustained only 237.423 requests per second, below the 250 target. These short local measurements cannot establish dedicated-host performance.

A second local run on December 15 produced the following results. The added latencies are monitor minus baseline in milliseconds. Negative differences mean a faster observation with monitoring enabled. Each comparison is a single four-second sample with 200 connections. Do not extrapolate these noisy results to a dedicated gateway.

| Protocol | Baseline req/s | Monitor req/s | Read p95 | JSON p95 | Read p99 | JSON p99 | Rollback ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 258.419 | 259.353 | −3.384 | −20.365 | +62.039 | +56.155 | 16.263 |
| HTTP/2 | 258.753 | 259.963 | −4.799 | +0.243 | −3.130 | −0.419 | 333.606 |

Both HTTP/1.1 p99 increases exceeded the 15 ms budget. All four rates exceeded 250 requests per second on this repeat. The earlier throughput miss remains recorded. Separate guests and the full measurement duration remain necessary to resolve the capacity blocker.

## December 15 regression check

The [candidate](https://github.com/agit8or1/pr0tect/commit/3cb0dc7de5377bd5b3d2dc1ed30c4792bfb7667c) missed the HTTP/2 throughput target and all four HTTP/1.1 added latency limits on this shared runner. These are synthetic gateway measurements. The Add service listener has a separate HTTP/1.1 implementation.

| Run | Protocol | Requests/s off | Requests/s on | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Before snapshot timestamp](capacity-precheck-20261215.jsonl) | HTTP/1.1 | 259.602 | 252.306 | −72.714 | −50.865 | −64.244 | −74.668 |
| Before snapshot timestamp | HTTP/2 | 252.607 | 243.273 | −51.660 | −45.137 | −54.795 | −55.103 |
| [Candidate](capacity-smoke-20261215.jsonl) | HTTP/1.1 | 253.166 | 254.270 | +36.387 | +28.169 | +20.124 | +18.825 |
| Candidate | HTTP/2 | 220.905 | 230.671 | −236.582 | −264.906 | −31.414 | −227.129 |

Each four-second interval used 200 connections and recorded all 1,040 requests. Inspection-on runs had zero audit losses, gaps or errors. The disabled controls recorded the expected inspection gaps. Baseline rates and scheduling delays varied substantially, so negative differences cannot establish a benefit. Both runs used the smoke profile. Dedicated paired trials and recovery measurements remain required.
