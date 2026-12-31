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

## December 15 regression check

The [candidate](https://github.com/agit8or1/pr0tect/commit/3cb0dc7de5377bd5b3d2dc1ed30c4792bfb7667c) missed the HTTP/2 throughput target and all four HTTP/1.1 added latency limits on this shared runner. These are synthetic gateway measurements. The Add service listener has a separate HTTP/1.1 implementation.

| Run | Protocol | Requests/s off | Requests/s on | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Before snapshot timestamp](capacity-precheck-20261215.jsonl) | HTTP/1.1 | 259.602 | 252.306 | −72.714 | −50.865 | −64.244 | −74.668 |
| Before snapshot timestamp | HTTP/2 | 252.607 | 243.273 | −51.660 | −45.137 | −54.795 | −55.103 |
| [Candidate](capacity-smoke-20261215.jsonl) | HTTP/1.1 | 253.166 | 254.270 | +36.387 | +28.169 | +20.124 | +18.825 |
| Candidate | HTTP/2 | 220.905 | 230.671 | −236.582 | −264.906 | −31.414 | −227.129 |

Each four-second interval used 200 connections and recorded all 1,040 requests. Inspection-on runs had zero audit losses, gaps or errors. The disabled controls recorded the expected inspection gaps. Baseline rates and scheduling delays varied substantially, so negative differences cannot establish a benefit. Both runs used the smoke profile. Dedicated paired trials and recovery measurements remain required.

### December 16 recovery regression

The [local readiness run](TEST_READINESS.md#december-16-verification) on the v0.1.0-dev.2 candidate recorded these [rollback observations](rollback-load-20261216.jsonl).

| Protocol | Background requests/s | Observations | Lost | Gaps | Rollback to HTTP 200 |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 260.000 | 2,602 | 0 | 0 | 9.188 ms |
| HTTP/2 | 258.714 | 2,602 | 0 | 0 | 543.768 ms |

The isolated rollback fixture maintained 199 background connections in each case. Both rates exceeded 250 requests/s and the restored request completed within the recovery budget. This is a ten-second, shared-runner recovery exercise. It does not establish the 15-minute paired latency results, recovery on the target hardware, or live listener capacity.


## December 19 regression check

The [v0.1.0-dev.5 candidate](https://github.com/agit8or1/pr0tect/commit/35092f634616897f6aba716f09022758f680c354) completed a [four-run paired smoke](capacity-smoke-20261219.jsonl) on a shared Linux runner with four assigned gateway CPUs, one origin CPU and four client CPUs. Each run held 200 TLS connections open, warmed for two seconds and measured four seconds at 260 offered requests/s. The pilot gateway is separate from the installed live web listeners.

| Protocol | Requests/s off | Requests/s on | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Latency limits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | 260.000 | 260.000 | +0.091 | −0.934 | −0.334 | −6.746 | Met |
| HTTP/2 | 260.000 | 260.000 | +6.006 | +7.386 | +37.844 | +40.538 | Miss |

All four runs returned 1,040 expected responses with an observation for each, zero errors and zero lost writes. Both inspected runs reported zero gaps; each disabled control had 1,040 intentional gaps. Maximum average CPU was 11.13% of four CPUs and maximum process RSS was 210.23 MiB. These four-second, same-host samples cannot explain the HTTP/2 latency miss or satisfy the dedicated 15-minute trials. Keep P6-05 open.


## December 20 bounded HTTP/2 write comparison

The [candidate v0.1.0-dev.6](https://github.com/agit8or1/pr0tect/commit/c61ef7d0c06aa9d1d3aaa987a9fbceea076018e5) batches outgoing HTTP/2 response frames in at most 64 KiB of body data per flush, respecting the peer's frame size and flow-control credit. This changes neither inspection nor audit writes. In the in-memory 256 KiB response fixture with a 256 KiB peer window, the prior implementation performed 16 nonempty writes and the candidate performed four. Both returned the exact bytes. The [new tests](../scripts/test_http2_batch.py) exercise the default window, repeated cookie fields and a reset while waiting for credit. The real TLS session tests exercise subsequent requests on the same connection.

The same shared host ran two pairs per protocol before and after the change, with 200 TLS connections, four seconds of warmup, twelve seconds of measurement and 260 offered requests/s in each interval. These sequential tests use the same workload and assigned CPUs, not dedicated hardware or randomized cross-version runs. See [before](capacity-20261220-before.jsonl) and [after](capacity-20261220-after.jsonl).

| Version | Protocol | Pair | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Latency limits |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| dev.5 | HTTP/1.1 | 1 | +1.216 | +0.328 | +2.152 | −0.322 | Met |
| dev.5 | HTTP/1.1 | 2 | −3.813 | −2.721 | −16.230 | +2.473 | Met |
| dev.5 | HTTP/2 | 1 | −0.237 | −0.578 | −9.108 | −21.172 | Met |
| dev.5 | HTTP/2 | 2 | −1.018 | −0.688 | −11.880 | −6.979 | Met |
| dev.6 | HTTP/1.1 | 1 | +0.636 | +1.363 | +2.462 | +2.485 | Met |
| dev.6 | HTTP/1.1 | 2 | +0.145 | +0.075 | +0.071 | +1.565 | Met |
| dev.6 | HTTP/2 | 1 | +3.417 | +2.553 | +47.486 | +78.520 | Miss |
| dev.6 | HTTP/2 | 2 | −31.718 | −36.128 | −115.449 | −86.555 | Met |

Each of the 16 intervals delivered 3,120 expected responses (49,920 in total), 260 requests/s, zero errors and no lost audit writes. Inspection-on intervals had zero inspection gaps; inspection-off controls had the intentional gaps. The maximum observed average CPU was 10.64% before and 10.51% after, and the maximum RSS was 295.21 and 295.29 MiB respectively. In candidate HTTP/2 pair 1 the inspected run had 20.492 ms p99 client dispatch lag and missed the added-latency limits. The second pair had a slower uninspected run. These samples demonstrate fewer writes in the bounded fixture, not a verified end-to-end latency improvement. Candidate HTTP/2 p99 is still a blocker, and dedicated target trials remain required. Do not grant P6-05 credit.

## December 23 regression check

The [v0.1.0-dev.9 candidate](https://github.com/agit8or1/pr0tect/commit/233c42515c07122386000d396f9a81a6687a1d70) repeated the [200-connection smoke](capacity-smoke-20261223.jsonl) with two seconds warm-up and four seconds measured per configuration. Each interval relayed 1,040 exact synthetic responses at 260 requests/s, with zero errors, lost writes or unexpected matches. Both inspected intervals recorded zero inspection gaps. Baseline gaps were intentional.

| Protocol | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Short-run latency limits |
| --- | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | +0.765 | +3.804 | +11.899 | +36.946 | Miss |
| HTTP/2 | +1.476 | −1.436 | −3.950 | −27.779 | Met |

No pilot gateway performance code changed today. The gateway, origin and client shared one runner; the short result neither establishes a regression from this candidate nor clears prior misses. The installed web listener is distinct. Repeat the dedicated target run and measure recovery under sustained load before granting P6-05 credit.


## December 24 regression check

The [v0.1.0-dev.10 candidate](https://github.com/agit8or1/pr0tect/commit/f97b6d57e3a40b5c56956db7060fa937808592f6) repeated the [200-connection smoke](capacity-smoke-20261224.jsonl) with two seconds warm-up and four seconds measured per configuration. All 4,160 expected synthetic responses were observed, zero errors, lost writes or unexpected matches; both inspected intervals recorded zero inspection gaps. The HTTP/2 baseline finished at 259.415 requests/s (six late completions), and the other three intervals achieved 260 requests/s.

| Protocol | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Short-run latency limits |
| --- | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | −2.132 | −3.616 | −29.631 | −6.340 | Met |
| HTTP/2 | −2.366 | −2.373 | −4.965 | −3.272 | Met |

The separate local rollback fixture preserved 2,602 audit records for each protocol with zero losses or gaps, at 260.000 HTTP/1.1 and 256.515 HTTP/2 background requests/s. Recovery to HTTP 200 took 172.046 ms and 256.360 ms respectively. Both were within the short-run rate and recovery limits.

No pilot data-plane performance code changed on this candidate. Both baseline and inspected traffic shared the same runner; negative differences reflect sampling and shared-runner variability, not demonstrated inspection acceleration. These short observations do not clear prior paired misses and do not substitute for dedicated 15-minute target trials and sustained rollback evidence. P6-05 remains open.


## December 25 regression check

The [v0.1.0-dev.11 candidate](https://github.com/agit8or1/pr0tect/commit/d243494c3cc10a215c0e297b8d100026d33a3c70) repeated the [200-connection shared-runner smoke](capacity-smoke-20261225.jsonl) with two seconds warm-up and four seconds measured per configuration. All 4,160 expected responses were observed, 1,040 per interval; zero errors, lost writes or unexpected matches, and zero gaps in inspected runs. The HTTP/2 inspection interval finished at 259.813 requests/s (three late completions); the other three achieved 260 requests/s.

| Protocol | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Short-run latency limits |
| --- | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | −2.485 | +0.253 | −11.996 | +1.103 | Met |
| HTTP/2 | −17.793 | −21.061 | −85.120 | −90.621 | Met |

The separate local rollback fixture preserved 2,602 audit records per protocol with zero losses or gaps, at 259.047 HTTP/1.1 and 218.601 HTTP/2 background requests/s. Recovery to HTTP 200 took 613.510 and 926.425 ms respectively. HTTP/2 missed the 250 requests/s target during rollback, even though the recovery time was within budget.

No pilot data-plane performance code changed on this candidate. Both short pairs met the added-latency limits, but negative measurements and run-to-run rate variation reflect shared-runner sampling, not a demonstrated performance gain or loss attributable to the change. Dedicated 15-minute target trials and sustained rollback evidence remain required; P6-05 remains open.


## Check a new measurement before interpreting it

The read-only [capacity evidence verifier](../scripts/capacity_evidence.py) accepts the synthetic driver JSONL for all four profiles: `smoke` (one four-second pair per protocol), `small` (three 20-second pairs per protocol, 40 connections), `short` (three 30-second pairs), and `full` (three 15-minute pairs, five-minute warm-up per interval; about four hours in total). It uses only Python's standard library and does not start services, use external endpoints, alter rules, or edit evidence. Run the workload only in the isolated development lab, not on a user system:

```sh
PYTHONPATH=. python scripts/capacity_lab.py --profile smoke > capacity.jsonl
python scripts/capacity_evidence.py capacity.jsonl --profile smoke --verify-current
```

Select the **same profile** for the driver and verifier. Keep every original row, including a missed trial; a partial or repeated trial is invalid. `--verify-current` checks the recorded source and rules hashes against the current checkout (older reports may be evaluated without this flag). A hash match is not a signature, a proof of physical resources or independent review. The new driver records the selected local profile, includes the verifier and rules bytes in the source identity, and counts completions in consecutive ten-second windows (or the shorter measured interval).

The report distinguishes the **drained rate** (all expected responses divided by the elapsed time including final drain) from the **in-window rate** (responses finished before the measured interval ended, divided by the interval). It checks both against 250 req/s, or 50 req/s for the compact profile, records late completions and the worst completion window without creating a new acceptance budget for individual windows. It also checks pair completeness, 200/40 active connections, expected response and audit counts, intentional inspection-off gaps, unexpected matches/errors, ordered finite p50/p95/p99 timings, average CPU <=75%, RSS <=4 GiB and all four added-latency thresholds per pair. The compact run is a separate sizing diagnostic. Older complete measurements can be read, but missing window data is reported as unknown. No results are pooled across protocols or trials.

| Exit | Meaning | Next action |
| --- | --- | --- |
| 0 | All measured numeric budgets met for the selected local profile. | Review every trial and retain the raw file and report. |
| 1 | Incomplete, malformed or mismatched evidence. | Correct the indicated input or rerun the whole profile. Do not count missing data. |
| 2 | One or more measured budgets missed. | Review the protocol, trial and specific failing metric in `findings`; retain the failure. |

All three outcomes retain `target_lab_verified: false`. Even the full-length profile remains a **single-host loopback fixture**. This tool cannot replace the dedicated Linux VM with separate client and upstream, sustained rollback, native evidence or independent release review. The rollback rehearsal now additionally outputs its observed interval and in-window completion count. No deployment or installation approval follows from these checks.

## December 26 regression check

The test-only capacity driver and verifier update left the previously pinned v0.1.0-dev.11 application unchanged. The [raw smoke](capacity-smoke-20261226.jsonl) and [machine-readable assessment](capacity-assessment-20261226.json) record exact current driver/source hashes and a successful `--verify-current`. Four intervals (two seconds warm-up, four seconds measured each, 200 persistent connections) observed 4,160 expected responses, all within their intervals at 260 req/s. Zero audit losses, unexpected errors or matches occurred; inspected intervals had zero gaps.

| Protocol | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Short-run latency limits |
| --- | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | +1.385 | +0.311 | +2.378 | +1.904 | Met |
| HTTP/2 | −1.418 | −0.015 | −4.499 | +0.136 | Met |

Both pairs met every measured budget in this short sample. No target credit is granted; the earlier misses and required dedicated target topology remain open. No runtime gateway code was changed.


The separate [rollback observations](rollback-load-20261226.jsonl) recorded all 2,602 audit records per protocol with no lost records or gaps. During rollback, HTTP/1.1 delivered 2,587 of 2,600 background responses within ten seconds (258.7 req/s; drained 259.184 req/s), and HTTP/2 delivered 2,586 (258.6 req/s; drained 259.349 req/s). The 13 and 14 late responses completed during drain. Recovery to HTTP 200 took 25.365 and 331.434 ms. Both short-run rates and rollback times met the numerical limits on this shared host; the December 25 throughput miss is not erased.

## December 27 regression check

The [raw smoke](capacity-smoke-20261227.jsonl) and [assessment](capacity-assessment-20261227.json) record the current v0.1.0-dev.12 source and rule hashes, with `--verify-current` matching. All 4,160 expected responses completed, including ten during drain, with zero lost audit records, unexpected errors or matches; inspected intervals had no gaps. In-window rates were 258.5–260 requests/s. The HTTP/1.1 pair met the measured budgets; HTTP/2 exceeded all four added-latency thresholds:

| Protocol | Added read p95 ms | Added JSON p95 ms | Added read p99 ms | Added JSON p99 ms | Short-run latency limits |
| --- | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1 | −152.329 | −140.476 | −96.317 | −90.928 | Met |
| HTTP/2 | +62.354 | +77.804 | +102.203 | +135.789 | Missed |

The extreme difference between baseline and inspection in the HTTP/1.1 sample illustrates variability on a shared runner. The verifier correctly returned `MISSED` for the complete sample (exit 2); no repeated trial replaces it.

The separate [rollback observations](rollback-load-20261227.jsonl) record 2,602 audit records per protocol with zero lost records or gaps. HTTP/1.1 and HTTP/2 completed 1,895 and 1,446 of 2,600 background responses within their ten-second intervals (189.5 and 144.6 req/s), and drained at 187.552 and 155.019 req/s respectively. Both missed the 250 req/s rate target. Recovery to HTTP 200 took 1,205.520 ms and 1,079.561 ms, within the 30-second limit. These new misses are retained; the measurements are neither a dedicated target test nor proof of a regression caused by the new management recovery option.

## December 28 — separated rollback workload

The original [single-event-loop regression](#rollback-during-traffic) remains part of the readiness exercise. Its client workload, gateway, and synthetic origin compete on one event loop; its measurements cannot isolate the gateway's recovery time. The new [isolated rollback driver](../scripts/recovery_isolated.py) uses three local processes, disjoint CPU affinities, an 8 GiB gateway address-space limit, the same nonpersistent synthetic HTTPS origin and 199 open background connections plus one control slot. It uses only disposable loopback identities and rules. A private command channel initiates the scoped rollback of the signed trial inside the gateway; the controller measures through receipt of a successful HTTP 200 and expected response body on a fresh TLS connection while background traffic continues. The controller performs IPC off its client event loop. The gateway checks signed promotion, exact denial, quarantine and authenticated approval history. No real service is contacted.

Run these two commands only in an isolated development environment with at least six available CPUs:

```sh
PYTHONPATH=. python scripts/recovery_isolated.py > recovery.jsonl
PYTHONPATH=. python scripts/recovery_evidence.py recovery.jsonl --verify-current
```

The [read-only verifier](../scripts/recovery_evidence.py) validates both protocol rows, topology claims, source/rules hashes, response and audit counts, overlap of rollback and background traffic, drained and in-window rates, recovery time and CPU/RSS ceilings. It distinguishes an invalid report (exit 1) from a complete report with missed budgets (exit 2); it never grants target-lab credit. The driver itself fails on missing or unexpected traffic, incomplete audit accounting or an invalid control path. Five automated verifier tests use deliberately fabricated rows only to test validation and budget checks; they are not measurements.

The [actual local measurement](recovery-isolated-20261228.jsonl) and [assessment](recovery-isolated-assessment-20261228.json) from the shared Linux runner matched current driver and rule hashes. The gateway rolled back a signed trial in each protocol while the 199 background connections remained active. Every one of the 5,200 expected background responses and four measured control responses was verified, with 5,204 committed audit observations and no gaps or lost records. Each protocol included one expected 403 before recovery and one expected 200 afterward.

| Protocol | In-window requests/s | Drained requests/s | CPU (four-CPU allocation) | Peak RSS MiB | Rollback to HTTP 200 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 260.0 | 260.000 | 21.66% | 119.37 | 107.573 |
| HTTP/2 | 259.9 | 259.993 | 20.53% | 135.46 | 10.879 |

One HTTP/2 background response completed during drain. Both short samples met the measured throughput and recovery budgets. The new topology reduces competition within the controller event loop; this result neither proves the cause of the December 27 misses nor replaces those records. CPU affinity and address-space limits do not make a shared host dedicated. P6-05 still requires three paired 15-minute trials per configuration with independent client/origin machines and recovery on the target, plus full-host recovery evidence.

For comparison, the unchanged single-event-loop [rollback regression](rollback-load-20261228.jsonl) run during the full readiness exercise later that day preserved 2,602 observations per protocol without losses or gaps. HTTP/1.1 completed 2,479 of 2,600 background replies within ten seconds (247.9 req/s; drained 253.598 req/s), and HTTP/2 completed 2,288 (228.8 req/s; drained 239.191 req/s). Both missed the in-window 250 req/s budget and HTTP/2 missed drained throughput. Recovery took 853.862 and 1,013.131 ms respectively. These are separate workload samples, not a controlled before/after comparison. They do not qualify as target evidence. Both records are retained.

## December 30 shared-runner recovery check

No application or data-plane code changed on this candidate. [Readiness tooling](TEST_READINESS.md#december-30-continuation) now preserves the independent rehearsal outcomes in structured JSON, including failures. The [single-loop rollback results](rollback-load-20261230.jsonl) and [separated-process rollback results](recovery-isolated-20261230.jsonl) both verified HTTP 403 before rollback and HTTP 200 after, all 2,602 expected audit observations per protocol and zero losses or gaps. The [separated-process verifier](recovery-isolated-assessment-20261230.json) matched current source and rules and returned exit 2, MISSED.

| Workload | Protocol | In-window requests/s | Drained requests/s | Recovery ms |
| --- | --- | ---: | ---: | ---: |
| Single loop | HTTP/1.1 | 112.1 | 138.588 | 1495.498 |
| Single loop | HTTP/2 | 99.7 | 120.055 | 1441.150 |
| Separated processes | HTTP/1.1 | 196.3 | 213.100 | 793.357 |
| Separated processes | HTTP/2 | 141.9 | 171.302 | 1014.493 |

Both topologies missed the 250 requests/s in-window and drained throughput limits for both protocols. The isolated verifier reports 637 and 1,181 late background responses respectively and no recovery-time or resource-budget miss. These separate samples were taken on a shared host; the difference does not establish causation, and the slower rates are not evidence of a regression attributable to this test-only change. The December 28 short separated-process pass and all previous misses remain visible. Neither topology satisfies independent target machines, sustained trials or full-host recovery.

### Paired smoke and a verifier correction

The [paired smoke](capacity-smoke-20261230.jsonl) recorded four intervals of 1,040 expected responses, 200 connections, no response or audit losses, and no inspection gaps with inspection on. The original verifier [rejected the report](capacity-assessment-20261230.json) because one rounded rate differed from the quotient of the rounded elapsed time by 0.000523 requests/s. The producer rounds elapsed time to six decimals and rate to three decimals independently. The recorded source hash matched the exact pre-correction driver and rules.

The [verifier correction](../scripts/capacity_evidence.py) checks overlap of both rounding intervals rather than a fixed absolute tolerance. The same check is used by the rollback evidence verifier. Added regression tests accept the observed boundary and reject a rate another thousandth below it; both targeted suites passed (seven capacity and six recovery tests). Workload, thresholds and source measurements were not changed.

The [re-evaluation](capacity-assessment-20261230-rechecked.json) retains the original raw data and now returns MISSED: all four latency limits were missed for both protocol pairs. All four in-window and drained rates exceeded 250 requests/s. The reassessment intentionally has `source_match: null`: the source identity includes the verifier itself, which changed after the observation. This is a historical re-evaluation of the exact measured workload, not a current-source or dedicated-lab claim. No latency budget was relaxed.

## December 31 bounded upstream request write comparison

The [dev.14 source](https://github.com/agit8or1/pr0tect/commit/3c15bd86ef7d3a6fcc26b5d2ff490e7fa7b881b7) serializes each bounded HTTP/1.1 upstream request completely, then authorizes and submits its nonempty buffers together using the transport's writelines interface. This avoids separate header/body/empty-end transport calls. It changes neither request filtering, verified TLS, the origin session's client ownership, nor inspection, audit or blocking policy. The in-memory fixture verifies a single batch for a 256 KiB upload, exact body and framing, no empty tail for bodyless GET in HTTPS and HTTP, and no request bytes on authorization refusal. The TLS and web listener regressions also passed.

The separate [before](capacity-smoke-20261231-before.jsonl) and [after](capacity-smoke-20261231-after.jsonl) paired smoke workloads each ran 200 persistent clients with 260 offered requests/s, two seconds warm-up and four seconds measured per configuration. Both [before](capacity-assessment-20261231-before.json) and [after](capacity-assessment-20261231-after.json) assessments matched the respective source hashes at run time. All eight intervals completed every one of 1,040 expected responses in-window, zero errors or lost audit records, and no unintentional inspection gaps. Both protocol pairs met the short-run added-latency budgets in each candidate.

| Run | Protocol | Read p95 added ms | JSON p95 added ms | Read p99 added ms | JSON p99 added ms |
| --- | --- | ---: | ---: | ---: | ---: |
| Before | HTTP/1.1 | 0.023 | 0.025 | -0.579 | 0.133 |
| Before | HTTP/2 | 0.122 | -0.006 | 8.614 | 0.737 |
| After | HTTP/1.1 | 0.178 | 0.403 | 1.188 | 9.118 |
| After | HTTP/2 | 0.304 | 0.137 | 0.747 | 3.743 |

Each interval measured 260.0 req/s in-window and drained. This is a sequential short shared-host comparison, not a controlled causal speedup or a sustained target result. The prior misses remain recorded. The batching test demonstrates fewer calls at the writer API boundary, not a guaranteed number of network packets or a latency improvement. Keep P6-05 open.

The maximum reported average CPU over the four gateway samples was 6.04% before and 6.63% after (four assigned CPUs); maximum peak RSS was 210.96 MiB before and 210.01 MiB after. These values are below the short-run ceilings and do not demonstrate reduced CPU or memory cost from batching.

The separate [process-isolated recovery rehearsal](recovery-isolated-20261231.jsonl) and [assessment](recovery-isolated-assessment-20261231.json) matched the current source and rules, and both short-run budgets were met. All 2,602 audit observations per protocol were accounted for with no unintended inspection gaps or audit loss. HTTP/1.1 measured 260.0/260.0 req/s in-window/drained, 70.657 ms rollback; HTTP/2 measured 258.0/259.019 req/s, 8.304 ms rollback, and 20 responses after the measurement window. CPU was 17.5%/20.57% and peak RSS 132.25/136.79 MiB. The dedicated machines, sustained trials and full host recovery remain unverified.
