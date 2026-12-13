# Loopback HTTPS gateway

[Overview](../README.md) · [P2 acceptance criteria](../ROADMAP.md#p2) · [TLS lab](TLS_LAB.md)

The P2 lab proxies a single fictional site to one approved HTTPS origin. Both network endpoints are fixed to IPv4 loopback. The proxy evaluates HTTP/1.1 metadata in monitor mode. It does not evaluate exploit signatures, decrypt third-party traffic, change firewall rules or promote a policy.

## Run the disposable lab

Install the [lab dependencies](TLS_LAB.md) in a Linux virtual environment. From the repository root, run the following command.

```sh
python3 -m pr0tect gateway-demo
```

The command creates temporary credentials, an inventory, a local issuer and two ephemeral TLS listeners. An independent HTTP client makes three requests. The command verifies the outcomes, prints redacted decisions, closes both listeners and removes the temporary state. A mismatch returns a nonzero exit status.

| Request | Expected response | Evidence |
| --- | --- | --- |
| GET /preview | 200 | No route rule matched |
| POST /preview with a small body | 200 | WEB-001 and WEB-002 matched. The origin returned the original body. |
| Unconfigured HTTP host | 421 | No upstream request |

## Connect a local fixture

1. Prepare a test HTTPS origin on 127.0.0.1 with its own certificate and public CA file. Use a test DNS identity such as `origin.atlas.example`. No DNS or hosts-file changes are needed.
2. Follow the [inventory walkthrough](INVENTORY.md#keep-an-inventory). Review and approve the profile with the origin identity and local port. The example uses port 8443. Save the [monitor policy](../examples/portal-policy.json).
3. In an administrator session, run `probe portal --ca PATH` with the public CA for the origin. After verification succeeds, run `serve portal --ca PATH --port 9443`. The startup record includes both active revisions, the certificate fingerprint and the public trust file path.
4. In a separate terminal, run the following command for the example workspace.

```sh
curl --noproxy '*' --resolve portal.atlas.example:9443:127.0.0.1 \\
  --cacert .pr0tect/lab-ca-atlas/trust.pem https://portal.atlas.example:9443/preview
```

Use `events portal` in a second authenticated session to read the latest 100 events. Stop the gateway with Ctrl+C. A restart loads the latest approved inventory and monitor policy revisions. Certificate refresh runs every minute while the service is active. Keep each workspace private and use only a dedicated test origin. Any local process can attempt to contact the loopback listener.

## Source and rate checks

The optional [source policy](../examples/source-policy.json) adds a versioned, fictional reputation and country snapshot plus independent service and route budgets. In the Atlas session with policy revision 1, run the following command, then restart the lab listener.

```text
policy-save examples/source-policy.json --expect 1 --reason "Observe source and request budgets"
```

The proxy uses the connected peer by default. Only a configured trusted peer can supply one X-Forwarded-For chain. It walks at most eight entries from the right and stops at the first untrusted address. A broken or missing chain at a trusted peer leaves the source unknown. The origin receives no client-supplied forwarding claims. The local demo intentionally leaves loopback outside the geographic data. Unknown locations remain visible as gaps.

| Rule | What the observation means |
| --- | --- |
| SRC-001 | Address outside the configured IPv4 or IPv6 allowlist |
| SRC-002 | Address inside a listed reputation network |
| SRC-003 | Known country outside the configured list, using the most specific network |
| RATE-001 | Service token bucket exhausted |
| RATE-002 | Matching route token bucket exhausted |

A budget starts with `burst` tokens and refills continuously at `per_minute`. These are aggregate budgets shared by all clients of the service or route. No address is used as a throttle key or stored in the event. Each gateway start resets its counters. A match never blocks the request. Reputation inputs are local policy snapshots. External feed updates and country database refreshes remain open.

## Scope and limits

- TLS SNI and the HTTP host must match the configured service. The proxy sets the origin Host field and TLS identity from the approved upstream. It never follows redirects. It removes hop-by-hop and incoming forwarding headers. Application cookies and authorization headers pass to the configured origin. They are excluded from request events.
- The [pinned ruleset](../pr0tect/web-rules-v2.json) checks method, body size and media type for literal, case-sensitive paths. The query string is absent from matching and events. An unconfigured route has an explicit inspection gap. The rules evaluate metadata only. No body is interpreted as safe.
- The lab does not decompress encoded bodies. It records an inspection gap for encoded content or bodies over 64 KiB. Metadata findings can still accompany a gap. Valid requests within transport limits reach the origin regardless of matches.
- Transport limits are 16 KiB of headers, 100 header fields, a 1 MiB request, a 4 MiB response, 32 active exchanges after TLS negotiation and a 10-second exchange deadline. The drain timeout is a separate 10 seconds. Excess request size returns 413, overload returns 503, timeout returns 504, and upstream errors return 502. The gateway retains the most recent 1,000 request observations per service. A later successful write reports skipped event writes.
- One HTTP/1.1 exchange runs on each TLS connection. No HTTP/2, protocol upgrades, persistent connections, trailers, streaming responses, connection-bound authentication or RD Gateway support. Repeated lengths, ambiguous framing and unsupported request forms are rejected. Smaller synthetic tests do not establish throughput or compatibility with IIS, Apache or Nginx.

## Automated evidence

The December 13, 2026 Linux run used Python 3.12.16, cryptography 50.0.0 and h11 0.16.0. The [gateway suite](../scripts/test_gateway.py) compares direct and proxied status codes, header multisets and bodies for a redirect, duplicate cookies, a delayed reply, HEAD and a 256 KiB upload. Other tests exercise independent API decisions, untrusted TLS, unknown hosts, metadata privacy, framing, transport limits and rotation. The [source tests](../scripts/test_sources.py) cover IPv4, IPv6, trusted chains, unknown locations, overlapping geographic prefixes, shared addresses, independent counters and refill. The origin is a synthetic fixture. Server-specific compatibility, real sustained loads and HTTP/2 remain separate checks.

```sh
python3 -m unittest discover -s scripts -v
python3 scripts/dev_status.py --check
```
