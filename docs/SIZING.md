# VM sizing wizard

[Progress](../README.md#development-status) · [Capacity evidence](CAPACITY.md) · [Performance targets](PILOT.md#initial-performance-and-recovery-targets) · [Calculator](../pr0tect/ui/sizing.js)

**Use the estimate to choose a load test.** The wizard compares a workload with the VM resources available to the gateway. It never changes connection limits, starts workers, applies policy or grants deployment approval. The higher-core example is a model. It has not been benchmarked on a 40-vCPU host.

## Three examples

| Workload | Active users | Requests per user per minute | TLS connections per user | Target req/s | Target connections | Example VM | Estimated test allocation |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Small office | 25 | 12 | 1 | 7 | 32 | 2 vCPU, 4 GiB | 2 vCPU, 4 GiB |
| Business | 80 | 30 | 2 | 50 | 200 | 4 vCPU, 8 GiB | 4 vCPU, 8 GiB |
| High traffic | 800 | 120 | 2 | 2,000 | 2,000 | 40 vCPU, 128 GiB | 40 vCPU, 80 GiB across 10 workers |

Each preset includes 25% growth. A user count alone cannot predict demand. When logs are available, use measured peak requests per second and simultaneous open TLS connections directly. Include idle keep-alives, background activity and short bursts. A session count, a user count and a request rate all measure different things.

## Reading the result

1. **Traffic.** The wizard multiplies concurrent users by requests per minute and divides by 60. Connections equal users times connections per user. Measured traffic replaces both calculations. Growth applies once to both quantities before rounding up.
2. **VM and logs.** Enter available vCPUs and GiB after reserving resources for the OS and other services. The optional live reading uses process affinity, visible physical memory and the tightest visible Linux cgroup quotas, rounded down. Verify allocations separately, especially with CPU sharing, quotas hidden by a namespace or ballooned memory. The offline version has no host data.
3. **Test plan.** The small reference uses 2 vCPU and 4 GiB for up to 50 req/s and 40 connections. Larger workloads use a 4 vCPU, 8 GiB reference at 250 req/s and 200 connections. Both are test targets. A matching local benchmark can replace all four reference values. Divide each demand figure by its corresponding limit, round up and take the larger count. Multiply the reference CPU and memory by that count.

The 40-vCPU example needs eight processes by rate and ten by connections. The larger count determines the estimate. With 128 GiB available, the arithmetic leaves 48 GiB and no CPU reserve. The gateway currently allows 32 simultaneous TLS connections per process by default and at most 200. Its HTTP/2 implementation accepts one active stream per connection. The optional [worker pool](WORKERS.md) distributes new sessions and shares rate counters and audit storage. The automatic option selects ten workers on this VM. With default limits that allows 320 connections. Reaching the 2,000-connection test target would require the maximum 200 per worker and would leave no spare slots. The plan and its JSON export show the automatic count, aggregate limits, connections required per worker and any worker shortfall. The default gateway still uses one process. The [shared-host measurements](WORKERS.md#shared-host-measurements) reached 400 connections. Actual scaling on a 40+ vCPU VM remains unverified. Test the intended TLS handshake rate, payload sizes, upstream delays and inspection policy.

Payload bandwidth covers combined request and response bytes on one proxy leg. Multiply the target rate by average KiB and 8,192 for bits per second. TLS framing and transport overhead are additional. An example averaging 64 KiB at 2,000 req/s needs about 1.05 Gbps of payload per leg. A shared interface must also carry the other leg.

For log planning, the wizard applies the chosen average duty percentage to the rounded target rate, assumes one event per request and multiplies by 86,400 seconds, retention days and event bytes. The high-traffic preset at 15% average utilization and 1,024 bytes per event estimates 741.58 GiB over 30 days. Add room for indexes, replicas and backups. Longer retention needs external storage. The gateway keeps only the latest 1,000 request events per service.

The JSON plan includes the active numeric inputs, reference values, estimates and limit warnings. Print view includes the test checklist. Neither option contains tenant names, host identifiers, keys or request history. The wizard initiates no network requests and stores no browser preferences. It has no connection to either honeypot reporting channel.

## Compact workload evidence

On December 13, 2026 the [compact exercise](../scripts/capacity_lab.py) used two gateway CPUs and a 4 GiB process address-space limit on the shared Debian 13 AMD EPYC host described in [the earlier exercise](CAPACITY.md#how-the-measurements-were-made). The client and synthetic origin used separate processes and disjoint CPU affinity. Each configuration opened 40 TLS connections, warmed up for five seconds and sent 1,040 requests in 20 seconds with the same 80/15/5 read, JSON and upload mix. The 52 req/s offered load allowed 4% headroom over 50 req/s. The measurements cover persistent connections after setup.

All 12,480 responses matched and all observations committed. There were zero inspection gaps in the 6,240 enabled requests. Peak gateway RSS was 98.34 MiB. The highest trial-average gateway CPU was 17.31% of the two-CPU allocation. Two of six pairs met all four latency budgets. The gateway maintainer still needs to repeat the tests on dedicated VMs. This workload is separate from the 200-connection comparison.

Rates are requests per second. Timing columns show inspection on minus off in milliseconds. The added latency limits are 5 ms at p95 and 15 ms at p99 for reads and JSON.

| Protocol / trial | Rate off | Rate on | Read p95 | JSON p95 | Read p99 | JSON p99 | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| HTTP/1.1  /  1 | 52.000 | 52.000 | -1.159 | -0.132 | +6.385 | +30.898 | Miss |
| HTTP/1.1  /  2 | 52.000 | 52.000 | -2.272 | -2.111 | +4.918 | -21.890 | Met |
| HTTP/1.1  /  3 | 52.000 | 52.000 | +0.743 | -1.864 | +8.795 | +19.202 | Miss |
| HTTP/2  /  1 | 52.000 | 52.000 | -8.010 | -2.172 | -37.954 | +42.940 | Miss |
| HTTP/2  /  2 | 52.000 | 52.000 | -3.403 | -2.744 | -20.256 | -30.893 | Met |
| HTTP/2  /  3 | 52.000 | 52.000 | +16.721 | +37.223 | +31.803 | -29.962 | Miss |

The [raw file](compact-capacity.jsonl) includes warm-up settings, resource limits, rule and source hashes, dispatch lag and p50/p95/p99 for every workload. Its source hash covers the [compact driver](https://github.com/agit8or1/pr0tect/blob/52594d58e82f4394e67f406c67b39ad51d2986f1/scripts/capacity_lab.py) and the [pre-wizard runtime](https://github.com/agit8or1/pr0tect/tree/e8853534a34bcb5fb54c4148de64ea54dfe5e1ad). The dashboard changes leave the gateway and inspector unchanged.

## Wizard verification

Local Chromium exercised the planner on an offline dashboard in both themes at widths of 320, 390, 600, 820, 1,024, 1,280 and 1,440 pixels. The checks covered the high-traffic preset, resource shortfall, invalid entries, a custom benchmark and direct traffic input. The standalone file exported the high-traffic plan as JSON and printed to one US Letter page. The browser made no external requests. [Automated checks](../scripts/test_sizing.py) cover synthetic 40-vCPU quotas on a larger host, nested limits, fractional quotas, unavailable readings and offline privacy. These are calculator and interface checks. They do not validate aggregate throughput.
