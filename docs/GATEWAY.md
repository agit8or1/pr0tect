# Loopback HTTPS gateway

[Overview](../README.md) · [P2 acceptance criteria](../ROADMAP.md#p2) · [TLS lab](TLS_LAB.md)

The P2 lab proxies a single fictional site to one approved HTTPS origin. Both network endpoints are fixed to IPv4 loopback. The proxy evaluates HTTP/1.1 and HTTP/2 request metadata and optional [JSON field contracts](CUSTOM_RULES.md) in monitor mode. It does not evaluate exploit signatures, decrypt third-party traffic, change firewall rules or promote a policy.

## Emergency response

The [traffic controls](TRAFFIC.md) are separate from the monitor policy. A local administrator can stop a service or select a recent alert to pause a specific source, method and route pair, or matched built-in or custom rule. Requests stopped by this control receive HTTP 503 before forwarding. The live dashboard distinguishes these responses from host refusals. Offline reports cannot operate the gateway.

## Interactive dashboard

The [service wizard](SERVICE_WIZARD.md) adds up to eight isolated monitors alongside the original portal. Each new listener has its own service identity and route policy. All use the same synthetic origin in the demo. The existing traffic charts and policy editor remain scoped to the original portal.

A local browser dashboard shows measured HTTPS results from a temporary gateway and synthetic origin. The initial 12 batches contain 134 requests. Of those, 113 matched no rule, 15 matched a rule and reached the origin, and six had an unknown hostname. Request details include the captured decision, policy revision and TLS round-trip time.

The dashboard retains at most 24 batches. Redacted reports exclude session credentials. The offline replay handles captured records without network access. All services are private to loopback. Local OS users with loopback access can exercise the lab. It has no public management interface.

## VM planning

The [sizing wizard](SIZING.md) works in the live dashboard and in disconnected views. Only the live view offers available CPU and memory readings where supported. Sizing inputs stay separate from dashboard history and replay traffic. Exporting a plan includes the selected numerical resource values.

## Policy review

[Custom rules](CUSTOM_RULES.md) can add endpoint-specific observations and a bounded JSON contract. A one-use preview covers the same synthetic cases before and after the change. The editor saves one change per revision. Restoring the built-in settings leaves custom rules unchanged.

The service view separates active settings from the current draft. Three settings control the method list on the preview route and the size and media type checks on the publishing route. A [restricted candidate builder](../pr0tect/review.py) evaluates all eight combinations with separate monitor instances. No external destination or free-form rule can be submitted.

The review compares both policies on the same selected synthetic requests. A route table counts new, cleared, unchanged and unknown outcomes. Refused hosts and incomplete inspection always count as unknown. A change in matches says nothing about actual blocking. All eight configurations remain monitor-only.

A change requires a matching session, origin, service policy revision, last run number and candidate digest. The temporary dashboard serializes saves with test traffic and limits each session to 64 revisions. Earlier observations keep their revision, UTC window and decision. Restoring settings creates a new revision. The offline view can compare drafts without changing the service.

The [dashboard tests](../scripts/test_dashboard.py) exercise a full change and restoration. The [view logic tests](../scripts/test_dashboard_ui.js) account for all 134 requests when comparing the two extreme settings. In the initial sample, 11 matches would clear, 113 outcomes stay unchanged, 10 are unknown and none would start matching. The configuration and history belong only to this temporary fixture.

## Method replay

The [offline reviewer](../pr0tect/simulation.py) compares the current WEB-001 method allowlist against a proposed replacement for one existing route. Manual review uses a saved, authenticated affected-build assessment. The reviewer requires an administrator and rechecks the tenant, service, approved inventory, current advisory fingerprint and policy revision and digest. A changed policy, withdrawal or failed vendor read requires renewed review. No AI provider or network request is involved.

The restricted JSON format `pr0tect-method-v1` permits only a monitor proposal with its binding, saved review ID, one literal route, a distinct nonempty subset of supported methods and a UTC expiry in the next seven days. The seven-day window is a provisional lab limit. The importer rejects candidates over 8 KiB, duplicate keys, other fields or actions, unknown routes, all-method proposals and unchanged settings. The SHA-256 identifies the normalized candidate. It grants no deployment authority.

The reviewer compares both method decisions on the same retained metadata. Up to 1,000 requests from one service enter the comparison. Prior policy and inventory revisions, other rulesets, missing data, skipped inspection and unconfigured routes stay unevaluable. Results include date bounds, per-route counts and separate fixture outcomes. An allowance only means that WEB-001 would accept the method. Other rules remain outside this projection.

The dashboard's Method replay panel compares toggling POST on the preview route. This standalone comparison uses all retained service metadata at capture, including compatibility checks. The main draft comparison still uses the selected dashboard batches and all three web rules. Neither comparison sends requests or promotes a policy.

| Synthetic comparison | New denials | New allowances | Unchanged | Unevaluable |
| --- | ---: | ---: | ---: | ---: |
| [1,000-event policy test](../scripts/test_simulation.py) | 2 | 1 | 987 | 10 |
| [Initial method panel](../scripts/test_dashboard_ui.js) | 0 | 5 | 119 | 16 |

The 1,000-event test removes HEAD and adds POST on the preview route. The separate seven-case fixture suite flags one legitimate HEAD request as a false positive and one unexpected POST as missed. It also checks the method expected for sign-in, upload and JSON submission. Fixtures without configured routes are marked untested. These are method contracts only. The [separate loopback trial](TRIAL.md) checks review, signing and enforcement. Echo fixtures cannot establish application authentication or file-processing correctness.

## Gateway validation

The gateway rehearsal checks three independent decisions.

| Request | Expected response | Evidence |
| --- | --- | --- |
| GET /preview | 200 | No route rule matched |
| POST /preview with a small body | 200 | WEB-001 and WEB-002 matched. The origin returned the original body. |
| Unconfigured HTTP host | 421 | No upstream request |

## Source and rate checks

The optional [source policy](../examples/source-policy.json) includes a versioned, fictional reputation and country snapshot plus independent service and route budgets.

The proxy uses the connected peer by default. Only a configured trusted peer can supply one X-Forwarded-For chain. It walks at most eight entries from the right and stops at the first untrusted address. A broken or missing chain at a trusted peer leaves the source unknown. The origin receives no client-supplied forwarding claims. The local demo intentionally leaves loopback outside the geographic data. Unknown locations remain visible as gaps.

| Rule | What the observation means |
| --- | --- |
| SRC-001 | Address outside the configured IPv4 or IPv6 allowlist |
| SRC-002 | Address inside a listed reputation network |
| SRC-003 | Known country outside the configured list, using the most specific network |
| RATE-001 | Service token bucket exhausted |
| RATE-002 | Matching route token bucket exhausted |

A budget starts with `burst` tokens and refills continuously at `per_minute`. These are aggregate budgets shared by all clients of the service or route. No address is used as a throttle key or stored in the event. Each gateway start resets its counters. A match never blocks the request. Reputation snapshots come from an approved list of up to 256 IPv4 or IPv6 addresses and CIDRs. Review pins the tenant, service, revision, source, terms, expiry and raw SHA-256. Approval appends a monitor policy revision. A stale or changed preview cannot be applied. Empty snapshots and catch-all networks are refused. An expired snapshot stops producing reputation matches and reports a gap. Acquisition of external files and country database refreshes remain operator-managed.

## Review an application baseline

An administrator selects a completed UTC window of up to 24 hours for one service. The preview compares the selected sample with the approved baseline. Approval checks the digest and previous revision in a write transaction. No baseline changes automatically.

The preview includes only complete metadata observations with a 2xx or 3xx status, no rule match and the current service and policy revisions. It counts exclusions. Request events contain method labels, literal configured routes and size buckets. The sample reports their distributions and a requests-per-minute histogram including quiet minutes. A change of at least 20 percentage points in a category flags that distribution for review. A configuration revision change is reported separately.

A window with fewer than 20 eligible records, reported event loss, a [possible worker audit gap](WORKERS.md#recovery-history) or possible clipping at the retention limit cannot replace the baseline. These thresholds are provisional. The gateway cannot prove complete capture across outages. Select windows only after checking availability independently. The [automated baseline tests](../scripts/test_baseline.py) cover changed, stale and incomplete windows, role restrictions and explicit replacement.

## Workflow compatibility

The standalone workflow check starts its own gateway. Only one gateway or supervisor can control a service in a workspace at a time. A second listener is refused to keep response decisions consistent. Use a dedicated synthetic workspace for separate compatibility runs.

The [versioned workflow checks](../pr0tect/compatibility.py) compare an approved, opt-in HTTPS fixture directly and through the local gateway. Each requires both the expected result and agreement between the two paths. A pair of identical error pages fails. The test ignores connection framing and the changing server clock. Only the outcome, profile, scope, status codes, timestamps and round-trip timings are retained. The configured product is an inventory declaration.

| Profile v1 check | Required observation |
| --- | --- |
| Authentication | HTTP 401 and the expected Bearer challenge. No credentials are sent. |
| Redirect | HTTP 302 and the expected relative location without following it. |
| Cookies | Two separate response fields with the declared attributes. |
| Delayed response | Both paths preserve the one-second wait within the fixture tolerance. |
| Upload | The full 256 KiB binary body returns unchanged. |
| JSON API | The sample JSON submission returns unchanged. |

The December 13 synthetic run passed six of six checks for **iis-portal-v1**. The [automated tests](../scripts/test_compatibility.py) also detected missing cookies, changed responses, an invalid delay and a missing opt-in marker. The marker check precedes all submissions. This verifies the comparison code only.

On December 13, 2026, the [real server matrix](https://github.com/agit8or1/pr0tect/actions/runs/49161575107) passed all 18 comparisons. The IIS job used a temporary ASP.NET handler. Apache and Nginx each terminated TLS in front of a local fixture. These three jobs used isolated GitHub-hosted runners, temporary certificates and HTTP/1.1. They establish compatibility for the exact profile below. A one-second delay tests response parity only.

| Target | Independently verified server versions |
| --- | --- |
| Microsoft IIS | [10.0 on Windows Server 2022](https://github.com/agit8or1/pr0tect/actions/runs/49161575107/job/151231479557) · 6/6 |
| Apache HTTP Server | [2.4.58 on Ubuntu 24.04](https://github.com/agit8or1/pr0tect/actions/runs/49161575107/job/151231479537) · 6/6 |
| Nginx | [1.24.0 on Ubuntu 24.04](https://github.com/agit8or1/pr0tect/actions/runs/49161575107/job/151231479564) · 6/6 |

Windows integrated authentication, RD Gateway, WebSockets and HTTP/2 remain outside this profile. The authentication check does not establish login compatibility. RD Gateway requires its own protocol review.

## Scope and limits

- TLS SNI and the HTTP host must match the configured service. The proxy sets the origin Host field and TLS identity from the approved upstream. It never follows redirects. It removes hop-by-hop and incoming forwarding headers. Application cookies and authorization headers pass to the configured origin. They are excluded from request events.
- The [pinned ruleset](../pr0tect/web-rules-v2.json) checks method, body size and media type for literal, case-sensitive paths. The query string is absent from matching and events. An unconfigured route has an explicit inspection gap. The rules evaluate metadata only. No body is interpreted as safe.
- The lab checks the size of a single gzip member without changing the bytes sent upstream. It reads at most 64 KiB of compressed input for this check and allows one extra output byte to detect overflow. WEB-002 uses the larger of the wire size and measured expanded size. An expansion beyond 64 KiB reports `expansion_limit` and a lower bound. Oversized input reports `inspection_budget`. Unsupported encodings, invalid gzip, trailing bytes or multiple members report `encoded_body`. Any gap marks inspection as skipped even when a metadata rule also matched. Valid requests within transport limits reach the origin regardless of matches.
- Transport limits are 16 KiB of headers, 100 header fields, a 1 MiB request, a 4 MiB response, 32 concurrent connections after TLS negotiation by default (configurable up to 200) and a 10-second exchange deadline. The drain timeout is a separate 10 seconds. Excess request size returns 413, timeout returns 504 and upstream errors return 502. An overloaded single process responds with 503. A saturated worker pool counts the rejection and closes the incoming socket before TLS. The gateway retains the most recent 1,000 request observations per service. A later successful write reports skipped event writes.
- The gateway negotiates HTTP/1.1 or HTTP/2 with the client over TLS. The origin connection uses verified HTTP/1.1. Each client connection handles one exchange by default. An explicit limit allows up to 4,096 sequential exchanges. HTTP/2 advertises one concurrent stream and sends GOAWAY at the final response. Stream multiplexing, cleartext upgrades, HTTP/2 to the origin, trailers, streaming responses, connection-bound authentication and RD Gateway are unsupported. Repeated lengths and unsupported request forms are rejected. The separate passive sensor stays HTTP/1.1-only.

## Sequential sessions

The optional [Linux worker pool](WORKERS.md) applies these limits per worker, shares service and route counters, and distributes new TLS sessions through a single listener.

The [gateway](../pr0tect/gateway.py) keeps each TLS session and its upstream socket private to a single client. An HTTP/1.1 origin socket can be reused only after a complete length-delimited response. Explicit closure, trailing data, changed trust context or expired peer certificate prevents reuse. Failed requests are never replayed. The session stops accepting further exchanges by the 30-minute deadline or earlier when its request limit is reached. Each new request must pass host, framing, inspection and any active trial checks, even after a mid-session promotion. A client that disconnects between requests contributes no extra request record.

The optional [audit writer](../pr0tect/journal.py) enables SQLite write-ahead logging for the private workspace. That database setting persists after the process exits. Keep all SQLite journal and shared-memory files in the same protected directory. Copying a running database file alone can miss committed transactions. Use the [isolated configuration backup](OPERATIONS.md#backup-and-recovery) for its declared scope.

The writer uses a separate SQLite connection with full synchronization, up to 256 queued observations and one in-flight batch of up to 32. Each session waits for its write result before reading the next exchange. A client can receive its response before the observation commits. A process crash during this interval can lose the observation. Failed writes and queue overflow are counted in memory and reported with the next successful request write. Normal shutdown drains the queue. The standard gateway uses inline logging unless the operator selects the separate writer.

The [session tests](../scripts/test_sessions.py) cover both protocols, separate origin connections, per-request scope checks, a changed trust context, bounded queues, cancelled clients, ordering, worker failures and recovery. This scope excludes connection-bound authentication and client stream multiplexing.

## Two-worker acceptance

On December 13, 2026 the [gateway acceptance exercise](../scripts/gateway_lab.py) ran the [recovery build](https://github.com/agit8or1/pr0tect/commit/5063127df4a9af758986c6839c6a0462980e642c) with two Linux workers, one synthetic TLS origin and a shared SQLite audit writer. Four independent exercises passed. The [Linux verification suite](../scripts/test_acceptance.py) repeats them alongside the two inventory exercises.

| Criteria | Observed result |
| --- | --- |
| P2-01, P2-03 | The configured host returned 200. An unknown HTTP host returned 421. Trusting a different private issuer for the origin returned 502 and a mismatch event. Neither rejection reached the application. Duplicate lengths on HTTP/1.1 and HTTP/2 and an unsupported HTTP upgrade returned 400. |
| P2-04, P2-05 | The installed file matched the pinned digest. The portal events identified web-lab-2, policy revision 4, route and rule IDs. The preview and publish routes produced independent method, size and content-type findings. Monitor mode preserved response bodies. |
| P2-06 | A request above 1 MiB returned 413. A compressed body expanding to 65,537 bytes reached the origin unchanged and recorded skipped inspection. With both single-slot workers occupied, a third connection was rejected before TLS. Both stalled requests reached the ten-second deadline and returned 504. A new request then succeeded. |
| P2-07, P2-08 | Only a trusted loopback peer supplied client identity. Allowed IPv4 and IPv6 fixtures passed. Listed networks produced separate allowlist, reputation and country findings. Unknown location produced a gap. With a shared address across two workers, the third publish triggered only the route budget. Two preview requests still fit the service budget. Later requests triggered the service budget. |
| P2-09 | HTTP/1.1 and HTTP/2 clients completed 58 exchanges. Four observations were insufficient. A reviewed 24-read window established a baseline. A 30-submission window changed method, path, size and per-minute distributions. The earlier digest could not authorize replacement. The new digest advanced the revision. |

The baseline exercise placed the real logged exchanges in three completed time windows by controlling the journal timestamp. It measured no sustained request rate. Server-specific compatibility remains covered by the [separate matrix](#workflow-compatibility). See [scope and limits](#scope-and-limits) for unsupported protocols.

## Automated evidence

The December 13, 2026 Linux run used Python 3.12.16, cryptography 50.0.0 and h11 0.16.0. The [gateway suite](../scripts/test_gateway.py) compares direct and proxied status codes, header multisets and bodies for a redirect, duplicate cookies, a delayed reply, HEAD and a 256 KiB upload. The gzip checks cover exact limits, expansion beyond the budget, truncated and concatenated streams, unsupported encodings and byte-for-byte forwarding. Other tests exercise independent API decisions, untrusted TLS, unknown hosts, metadata privacy, framing, transport limits and rotation. The [source tests](../scripts/test_sources.py) cover IPv4, IPv6, trusted chains, unknown locations, overlapping geographic prefixes, shared addresses, independent counters and refill. The HTTP/2 tests used h2 4.3.0 against a synthetic origin. A separate curl client using nghttp2 negotiated HTTP/2, received HTTP 200 and recovered an exact 262,144-byte upload. These checks do not establish throughput or multiplexing support. The independent real-server matrix above exercises HTTP/1.1.

```sh
python3 -m unittest discover -s scripts -v
python3 scripts/dev_status.py --check
```
