# Gateway failover lab

Two independent loopback HTTPS gateways use separate workspaces, test issuers, origins and TCP paths. One [selector](../pr0tect/availability.py) chooses an eligible path before forwarding a new connection. It probes the preferred path with a verified GET to /preview, then checks the other if necessary. Client traffic is never retried after handoff.

The lab pins the tenant, service, hostname, policy document and built-in rules. A changed profile revision, loaded route mismatch, stale policy, active traffic hold or unavailable path disqualifies the node. Each path must reach the expected local gateway port. A matched configuration alone cannot establish availability. Each node must also return HTTP 200 through its link. Clients must trust both lab issuers independently.

## Linux acceptance

Run `python -m unittest discover -s scripts -p test_availability.py`. The [December 14 exercise](../scripts/test_availability.py) checked the expected response body and both monitor rule matches in the selected gateway's audit log.

| Condition | Result for new connections |
| --- | --- |
| Healthy pair | Primary |
| Primary link disconnected | Secondary |
| Both links disconnected | Refused |
| Secondary restored | Secondary |
| Both restored | Primary |
| Primary loaded routes changed or listener stopped | Secondary |
| Primary disconnected and secondary policy stale | Refused |
| Client trusts primary issuer only | Secondary certificate rejected |

Both ephemeral issuers have the same display name. The first test exposed an ambiguous chain. Lab certificates now carry subject and authority key identifiers so the client can select the correct trust anchor. Hostname and signature checks remain enabled.

A follow-up check ran four bursts of eight requests, changing link availability between bursts. The primary handled 24 and the secondary handled eight. All responses matched. The test client and path probes exchange TLS close notifications before socket teardown. This corrected resets observed with abrupt client closure. All three relays finished with zero transport errors and zero expired sessions. This is a functional test and provides no capacity approval.

A hosted run exposed thread starvation when eight clients occupied the same worker pool used by blocking probes. The test reproduced the failure with eight workers. Probes now run asynchronously with bounded HTTP framing and verified TLS. Local retests passed with pools of two, four and eight workers. The regression test fixes the pool at eight to exercise this case.

## Limits

This tests a redundant monitor pair in one process with separate TCP listeners and simulated network partitions. The selector is a single point of failure. The test does not cover physical host loss, an independently replicated control plane, shared rate counters, stateful session migration, origin data replication or automatic enforcement failover. Custom rules, source policies, rate budgets, persistent sessions and active enforcement are excluded. Use a hostname without a port in the HTTP Host header for this fixture. No deployment approval follows from this exercise.
