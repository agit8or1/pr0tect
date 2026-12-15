# Multi-process HTTPS gateway

[Progress](../README.md#development-status) · [Deployment roadmap](../ROADMAP.md#f5) · [VM sizing](SIZING.md) · [Integration checks](../scripts/test_pool.py)

The optional [Linux supervisor](../pr0tect/pool.py) distributes new loopback TLS connections across independent [gateway workers](../pr0tect/worker.py). Each worker runs its own Python interpreter and event loop. The listener monitors one approved service by default. The default continues to run a single gateway with no supervisor.

## Emergency response

The supervisor owns the [per-service pauses and trigger counters](TRAFFIC.md). Workers check a shared version on every request and query the supervisor when controls are active. A change during origin setup prompts a second check before the first write. This recheck cannot count a detection twice. Idle connections see the current decision on the next request. Confirmed pauses apply to replacement workers without editing each process. Capacity measurements taken without active pauses do not establish throughput with these checks enabled.

The [40-worker JSON response exercise](CUSTOM_RULES.md#40-worker-verification) verified the same timed signature pause and release across 40 processes. Valid requests to the same route still returned HTTP 200. A refused HTTP/2 exchange closes the session, so subsequent requests require a fresh connection.

## Allocation

| Setting | Behavior |
| --- | --- |
| Workers | The default is 1. Explicit counts up to 128 allow trials with different CPU allocations. Workers share the CPU affinity inherited from the launcher. |
| Automatic selection | Divide available CPUs by four and whole GiB of visible RAM by eight. Round down, take the smaller result and clamp it to 1–128. Missing readings select one. A 40-vCPU, 128 GiB VM selects ten workers. |
| Connection budget | Each worker admits 32 connections by default, configurable from 1 through 200. Multiplying those limits gives an admission ceiling. A 10-worker pool at the default permits 320 connections. |
| Session budget | Each connection uses one worker and one private origin session. Sequential HTTP/1.1 and HTTP/2 requests follow the [same limits](GATEWAY.md#sequential-sessions) as a single gateway. HTTP/2 still allows one active stream. |
| Status | Startup reports the bound port, policy and profile revisions, certificate fingerprint, connection limits and worker counts. On Linux a running supervisor emits aggregate and per-worker JSON counters on SIGUSR1. The separate response listener is optional and restricted to loopback. |

The automatic rule follows the [sizing reference](SIZING.md). It cannot see other applications' future demand, virtualization overhead or failover reserves. The explicit count can oversubscribe a VM. Validate the target load, CPU allocation, memory and disk latency before relying on a configuration.

## Connection and policy ownership

The supervisor accepts each socket once. It transfers that descriptor to the least busy ready worker over a private Unix socket, rotating ties. A TLS handshake occupies a connection slot from admission. At saturation the supervisor closes a new connection before TLS and counts a rejection. It never forwards work to another worker after handoff. A disconnected write is never replayed.

The parent authenticates the administrator and freezes the approved route, origin trust, profile revision, monitor policy and ruleset digest at startup. Workers receive that snapshot instead of operator credentials or an open SQLite handle. A replacement gets the same snapshot even if another command saved a new revision. Restart the pool to adopt a new route, trust anchor or policy. Signed enforcement trials remain separate.

The supervisor owns service and route token buckets. Workers send a configured route identifier only when a rate check is required. An unrecognized path contributes only to the global budget. A worker replacement cannot refill these buckets. Other source, request and response checks execute in the worker.

The supervisor validates each candidate HTTPS identity and gives workers references to [sealed memory files](../pr0tect/tls_snapshot.py) over a private Unix socket. Multi-process mode requires Linux descriptor passing, memory file sealing and access to the process's own file descriptors under `/proc/self/fd`. Workers can read the key. The seals prevent a worker from modifying the shared bytes. The spawn configuration contains neither the private key nor its path.

Each worker performs an in-memory handshake, verifies the hostname, chain and expected leaf fingerprint, then acknowledges the current revision before accepting new connections. A change to the intermediate or issuer trust bundle also advances the revision. Existing sessions keep their original context. A rejected external update leaves the prior valid revision available even to a replacement worker. The [external renewal exercise](TLS_LAB.md#external-renewal-and-rollback) covers rollback and the limit of this recovery after supervisor shutdown.

## Failure and recovery

Workers send request metadata to one bounded audit writer. The supervisor assigns worker number, generation and profile revision. Commit receipts gate the next exchange on the same connection. SQLite uses full synchronization. Write-ahead logging remains optional and persists if selected. Retention is 1,000 request events for the entire service. A failed write increments the failure counter and the next committed event carries the loss count.

A client can receive a reply before its audit commit. A worker lost in that window may leave incomplete evidence. A worker exit records its generation, the number of interrupted connections and whether audit evidence may be missing. These are possible gaps, not a count of lost requests. Other workers continue accepting traffic. Clients on the lost worker must reconnect.

The supervisor watches control channels and worker heartbeats, retries failed workers with increasing delays, and stops the service after more than three failures per slot in 60 seconds. Initial startup requires every worker to confirm readiness. Normal termination stops admission, allows up to 12 seconds for sessions to drain, reaps children and finishes queued audit writes. The supervisor itself remains a single point of failure. Host failover and throughput on a dedicated 40+ vCPU VM remain unverified.

## Recovery history

The service event view can filter for worker exits and recoveries before selecting the latest 100 entries. The `workers_only` filter in the inventory and `--workers-only` option on the events command keep that history visible during heavy request traffic. Results remain scoped to the authenticated workspace and service.

Each exit records the pool identifier, slot, generation, policy and profile revisions, interrupted connection count and possible evidence gap. A matching recovery records elapsed milliseconds from detection until the replacement acknowledges the expected certificate. The clock includes cleanup, delay and retries. It excludes time before detection and client reconnects. Certificate refresh alone does not count as a recovery. The supervisor also reports cumulative interruptions, recoveries and the last recovery time per slot. Baseline approval rejects a window with a recorded possible evidence gap.

### Recovery exercise

On December 13, 2026 the [fault exercise](../scripts/worker_recovery_lab.py) ran on the [recovery build](https://github.com/agit8or1/pr0tect/commit/5063127df4a9af758986c6839c6a0462980e642c) on a shared nine-CPU Linux host. A synthetic TLS origin ran locally. The supervisor balanced 400 persistent connections over 40 workers. The exercise stopped one worker after the initial requests committed.

| Observation | Result |
| --- | ---: |
| Connections still usable | 390 |
| Interrupted connections | 10 |
| Replacement ready after detection | 383 ms |
| Fresh replacement connections | 10 |
| Verified replies with corresponding audit commits | 1,190 |
| Rejected connections / write failures | 0 / 0 |

After a further 790 exchanges the filtered history still returned the exit and recovery for the same pool, slot and policy revision. The exit retained a possible-gap warning. The exercise used planned requests, so it cannot establish how many in-flight records would survive a crash. The timing is a single observation. Dedicated VM and sustained-load testing remain open.

## Shared-host measurements

**All 79,200 measured replies passed verification.** The supervisor counted 79,200 corresponding audit commits, zero rejected connections, zero write errors and zero reported inspection gaps. All workers stayed on their first generation. The test checked cumulative commit counts. Retention still limits the events available for later review.

The [synthetic comparison](../scripts/worker_lab.py) ran on a shared Linux host. All trials assigned **six logical CPUs** to the supervisor and all its workers, one to the origin and two to the clients. The first two series cover the [original implementation](https://github.com/agit8or1/pr0tect/commit/312d3c026e6107a743467d854282100d500d29a4) (A) and the [revised shutdown and rotation handling](https://github.com/agit8or1/pr0tect/commit/bc0c22e66f714cd721567be4f96e6510111bde6b) (B). The [upstream TLS negotiation fix](https://github.com/agit8or1/pr0tect/commit/8791833b467de87b126c3315c72607bc964e6831) was then tested with ten and 40 workers (C). The one-worker control includes the supervisor. The ordinary single-process gateway runs without it.

Each trial used equal numbers of persistent HTTP/1.1 and HTTP/2 connections over loopback TLS. A read on every connection and four seconds of warmup preceded each 20-second measurement. Requests were 80% reads, 15% 8 KiB JSON and 5% 256 KiB uploads. The supervisor used one SQLite writer with WAL and full synchronization.

| Series | Workers | TLS per worker | Target req/s | Actual req/s | Read p99 ms | JSON p99 ms | Upload p99 ms | Peak sum MiB | CPU seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 1 | 200 | 260 | 260.0 | 25.109 | 19.451 | 34.412 | 371.28 | 12.34 |
| A | 2 | 100 | 260 | 260.0 | 35.207 | 37.185 | 60.089 | 406.58 | 13.72 |
| A | 4 | 50 | 260 | 259.585 | 59.226 | 50.693 | 140.679 | 476.32 | 20.32 |
| A | 10 | 40 | 400 | 399.985 | 148.954 | 142.475 | 247.889 | 951.95 | 40.5 |
| A | 40 | 10 | 400 | 399.986 | 308.335 | 321.77 | 585.472 | 1984.85 | 40.78 |
| B | 1 | 200 | 260 | 259.963 | 46.225 | 29.862 | 77.483 | 371.89 | 13.91 |
| B | 2 | 100 | 260 | 259.873 | 32.522 | 26.914 | 71.597 | 407.21 | 13.27 |
| B | 4 | 50 | 260 | 259.899 | 31.737 | 29.91 | 47.312 | 476.42 | 18.75 |
| B | 10 | 40 | 400 | 399.968 | 57.657 | 50.612 | 144.873 | 946.7 | 26.9 |
| B | 40 | 10 | 400 | 399.994 | 22.439 | 24.419 | 52.928 | 1982.0 | 23.74 |
| C | 10 | 40 | 400 | 400.0 | 24.898 | 22.9 | 59.906 | 947.16 | 26.13 |
| C | 40 | 10 | 400 | 399.905 | 180.862 | 197.162 | 223.296 | 1983.42 | 37.2 |

[Recorded measurements](worker-capacity.json) include each worker's connection and audit totals, clock times in UTC and p50, p95 and p99 in milliseconds. Latency includes client scheduling delays from the planned start to the verified reply. These values measure the entire exchange. Measuring added inspection latency requires a matching baseline. The actual rate includes late completions. CPU time sums the gateway processes through audit settlement. Adding their individual peak resident sizes can double count shared pages and peaks reached at different times.

The first three rows of A and B share 200 connections and 5,200 requests per trial. The ten-worker and 40-worker trials share 400 connections and 8,000 requests per trial. In all 400-connection trials, ten workers accepted 40 connections each and 40 workers accepted ten each. The 40-worker pool used about twice the summed peak memory of the ten-worker pool. Read p99 was higher with 40 workers in A and C and lower in B. The offered rate was fixed. These trials establish distribution and accounting under load, with no evidence of a throughput gain from oversubscribing the CPU allocation.

## Target VM validation

Run the same workload on a dedicated 40+ vCPU VM with sufficient client and origin capacity outside the gateway allocation. Compare automatic sizing, smaller pools and one worker per vCPU. Raise demand in steps, tracking the highest sustained rate that meets the latency and evidence requirements. Include connection churn, certificate rotation, worker loss and recovery while checking rate budgets and policy revisions. The 40-worker exercise on six logical CPUs leaves this gate open.

### Policy continuity during worker replacement

On December 14 the [40-process policy exercise](../scripts/worker_contract_lab.py) interrupted one active worker while a signature pause was in effect. The replacement took a new connection and honored the same restriction. Across 203 HTTP/2 requests, 41 returned the expected pause response. Valid exchanges passed and the affected traffic resumed after release. The shared runner does not qualify as a dedicated 40-vCPU VM.

### Retained evidence after worker recovery

The recovery driver closes the pool and inventory before opening a new authenticated connection. It checks the two lifecycle events against the pool, worker, generation, policy and recovery timing. It then verifies the 1,000 retained request events, including worker coverage, revisions, response status, inspection gaps and losses. The original 1,190 commits exceed the retention window. Reopening the database cannot establish whether a request was in flight at the instant the worker exited.

On December 15 the shared nine-CPU development run preserved 390 of 400 connections and reconnected ten. Replacement readiness took 639 ms. After reopening, the retained events covered all 40 workers and all ten replacement commits. Both lifecycle records remained, including the warning about a possible audit gap. Host power-loss recovery remains untested.

The [target driver](../scripts/target_capacity.py) now rejects mismatched workloads or missing worker counts. Its report compares 40 workers against ten at the same offered load. Positive deltas mean an increase at 40 workers. Latency changes are in milliseconds, ordered p50, p95 and p99 for each workflow. Check the actual gateway CPU allocation, on-time requests, CPU seconds and summed peak memory alongside throughput. The resource comparison does not remove the 40-vCPU VM requirement.
