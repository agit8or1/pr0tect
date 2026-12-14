# Multi-process HTTPS gateway

[Progress](../README.md#development-status) · [Deployment roadmap](../ROADMAP.md#f5) · [VM sizing](SIZING.md) · [Integration checks](../scripts/test_pool.py)

The optional [Linux supervisor](../pr0tect/pool.py) distributes new loopback TLS connections across independent [gateway workers](../pr0tect/worker.py). Each worker runs its own Python interpreter and event loop. The listener remains in monitor mode for one approved service. The default continues to run a single gateway with no supervisor.

## Allocation

| Setting | Behavior |
| --- | --- |
| Workers | The default is 1. Explicit counts up to 128 allow trials with different CPU allocations. Workers share the CPU affinity inherited from the launcher. |
| Automatic selection | Divide available CPUs by four and whole GiB of visible RAM by eight. Round down, take the smaller result and clamp it to 1–128. Missing readings select one. A 40-vCPU, 128 GiB VM selects ten workers. |
| Connection budget | Each worker admits 32 connections by default, configurable from 1 through 200. Multiplying those limits gives an admission ceiling. A 10-worker pool at the default permits 320 connections. |
| Session budget | Each connection uses one worker and one private origin session. Sequential HTTP/1.1 and HTTP/2 requests follow the [same limits](GATEWAY.md#sequential-sessions) as a single gateway. HTTP/2 still allows one active stream. |
| Status | Startup reports the bound port, policy and profile revisions, certificate fingerprint, connection limits and worker counts. On Linux a running supervisor emits aggregate and per-worker JSON counters on SIGUSR1. No extra management port is exposed. |

The automatic rule follows the [sizing reference](SIZING.md). It cannot see other applications' future demand, virtualization overhead or failover reserves. The explicit count can oversubscribe a VM. Validate the target load, CPU allocation, memory and disk latency before relying on a configuration.

## Connection and policy ownership

The supervisor accepts each socket once. It transfers that descriptor to the least busy ready worker over a private Unix socket, rotating ties. A TLS handshake occupies a connection slot from admission. At saturation the supervisor closes a new connection before TLS and counts a rejection. It never forwards work to another worker after handoff. A disconnected write is never replayed.

The parent authenticates the administrator and freezes the approved route, origin trust, profile revision, monitor policy and ruleset digest at startup. Workers receive that snapshot instead of operator credentials or an open SQLite handle. A replacement gets the same snapshot even if another command saved a new revision. Restart the pool to adopt a new route, trust anchor or policy. Signed enforcement trials remain separate.

The supervisor owns service and route token buckets. Workers send a configured route identifier only when a rate check is required. An unrecognized path contributes only to the global budget. A worker replacement cannot refill these buckets. Other source, request and response checks execute in the worker.

The supervisor handles certificate renewal. Each process loads its local key, verifies the hostname and chain through an in-memory TLS handshake and checks the supervisor's approved leaf fingerprint. On rotation the supervisor removes each worker from admission until the new fingerprint is acknowledged. Established connections keep their TLS session. A rejected replacement leaves the prior valid certificate active.

## Failure and recovery

Workers send request metadata to one bounded audit writer. The supervisor assigns worker number, generation and profile revision. Commit receipts gate the next exchange on the same connection. SQLite uses full synchronization. Write-ahead logging remains optional and persists if selected. Retention is 1,000 request events for the entire service. A failed write increments the failure counter and the next committed event carries the loss count.

A client can receive a reply before its audit commit. A worker lost in that window may leave incomplete evidence. A worker exit records its generation, the number of interrupted connections and whether audit evidence may be missing. These are possible gaps, not a count of lost requests. Other workers continue accepting traffic. Clients on the lost worker must reconnect.

The supervisor watches control channels and worker heartbeats, retries failed workers with increasing delays, and stops the service after more than three failures per slot in 60 seconds. Initial startup requires every worker to confirm readiness. Normal termination stops admission, allows up to 12 seconds for sessions to drain, reaps children and finishes queued audit writes. The supervisor itself remains a single point of failure. Host failover and throughput on a dedicated 40+ vCPU VM remain unverified.
