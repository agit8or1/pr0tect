# Gateway acceptance · 16 December 2026

[Beta.17 HTTPS upload inspection evidence](BETA17.md)
[Beta.16 service-bound CVE mitigation acceptance](BETA16.md)
[Beta.14 guided setup and acceptance results](BETA14.md) supersede the older attack counts below.
> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

> See [development preview and acceptance results](DEVELOPMENT_GATEWAY.md) for tenant networks, shared HTTPS, backend pools, private RD Gateway pairs and Threat Intelligence. The following notes describe the earlier release.

**Beta v0.1.0-beta.9 · Partial implementation, isolated validation only.** The development build uses native ModSecurity workers. The installed systemd gateway was neither changed nor interrogated for traffic. These figures describe the host packages and the development worker pair. A field operator still needs to verify routing, origin isolation and application compatibility. No production or pilot approval is implied.

## Beta.9 routing and signature coverage

Open **Protection → Routing map** or **Service health → Map**. [View the map](gateway-evidence/routing.png). Search by service, domain, address or port. The listener port selects one service. HTTPS checks the TLS name and HTTP Host before forwarding over verified TLS. Shared-port virtual hosts are unsupported. External DNS, NAT and direct-origin controls remain unverified. Previewing a route uses browser memory only. **Continue to service setup** copies the draft into the existing form. Origin testing and approval remain separate.

[Dashboard](gateway-evidence/dashboard-1280x720.png) shows the union of IDs in files loaded by ready worker pairs for running HTTPS services. With none running, it labels the default pool. Select a CVE, attack category or loaded ID count to inspect rules, scope by service and see which levels exceed policy. This installation loaded 536 IDs including 228 attack-tagged rules. Five rules name three CVEs. Rule 944240 requires PL2, above the default PL1. Fourteen distinct CVEs occur in source comments including historical notes. These comment references are listed separately and excluded from signature and event counts.

The beta.9 run passed 62 focused Python tests, Playwright settings and operations checks, and offline JavaScript checks. Browser checks included empty and configured gateways, CVE drill-downs, response policy activation, route search, conflict warnings and draft transfer on mobile. Local beta.6, beta.7 and beta.8 updaters staged this package in disposable directories. The full discovery log below covers the earlier WAF changes.

## Beta.8 update compatibility

The beta.6 browser updater requires the candidate to expose `pr0tect.managed.Firewall`. Beta.7 failed this probe after discovery. Beta.8 restores it. The [isolated staging check](../scripts/check_candidate.py) reproduced the beta.7 failure and successfully staged beta.8 from both beta.6 and beta.7. Each run used the previous updater, the committed package and host rules, and stopped after verifying the disposable trial link. No systemd restart was attempted. The inventory, screenshots and original file list below cover the preceding WAF work.

## What changed in the inventory

The previous 216 was a count of inbound SecRule entries carrying an ID, message and attack tag. That filter omitted controls, initialization, chained metadata and response files. The replacement reads the dpkg package list, checks expected files and packaged rule content, then compares independently generated worker manifests. A different worker manifest fails admission. The worker's native library identifies itself as **ModSecurity v3.0.12 (Linux)**. Ubuntu Noble provided `libmodsecurity3t64 3.0.12-1.1build2` and `modsecurity-crs 3.3.5-2` through the distribution archive. There was no local package drift in this run.

| Measurement | Installed package | Isolated signed candidate |
| --- | ---: | ---: |
| CRS version | 3.3.5-2 | 4.31.0 |
| Rule files under rules/ | 32 | 27 |
| Request files accepted by each worker | 25 | 18 |
| Response files unloaded by default | 7 | 9 |
| Additional setup files accepted | 1 | 1 |
| Unique IDs including setup | 634 | 637 |
| IDs in default accepted files including setup | 536 | 468 |
| Files accepted with outbound enabled, excluding setup | 32 | 27 |
| IDs in accepted files with outbound enabled, including setup | 634 | 637 |
| Effective or active rules | Unknown | Unknown |

There are 535 request IDs, 98 response IDs and one setup ID in the installed package. The 634 entries comprise 624 SecRule and 10 SecAction directives. The parser attached 167 chain continuations to their parents. Two optional Apache exclusion templates under /etc are present, hashed and explicitly outside the gateway load sequence. The gateway's own request processor and parser guards are separate from CRS. Service-specific outbound inspection is opt-in. The default pool continues to submit requests only. The library reports file acceptance. Conditional chains, skips, target changes, scoring and service policies can still change what evaluates on a request.

[File SHA-256 values, accepted filenames, distribution, release preview and rollback record](gateway-evidence/release.json)

| Installed PL metadata | IDs |
| --- | ---: |
| 1 | 164 |
| 2 | 51 |
| 3 | 19 |
| 4 | 7 |
| No explicit level | 393 |

Installed attack tag counts include protocol 67, SQL injection 49, XSS 30, disclosure 29, RCE 25, PHP injection 16, IP reputation 10, denial of service 8, generic 5, local and remote file inclusion 4 each, scanners and fixation 3 each, plus crawler, scripting, multipart header, deprecated header and Node.js injection at one each. Tags overlap. Description-derived labels help search and are not evidence of coverage. Five rules name three CVEs. There is no inferred CVE feed. The catalog tracks custom exact-path blocks separately. The first expanded baseline does not promote previously hidden IDs into the seven-day additions counter.

## Operating the development build

1. Open **Settings → Signatures**. Search by source, description, ID, severity, CVE or category. File acceptance, explicit ID removal and scoped exceptions are separate filters. Inspect the rule details for references and target metadata. Use **Custom rules** for enabled or disabled exact-path patches.
2. Check the file list and policy history under **Settings → Ruleset management**. Check official releases, then select **Verify & preview update**. The verifier downloads the official minimal ZIP, checks GitHub's SHA-256 when provided and requires an OpenPGP signature from the [OWASP CRS signing key](https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/). GnuPG and outbound HTTPS to the project and GitHub release endpoints are required. Failures leave the selected release in place.
3. Read the additions, removals and changed definitions. The signed candidate produced 208 added, 205 removed and 429 changed IDs. A definition hash includes metadata and chain changes, so a changed hash alone cannot establish changed behavior. The regression check runs ordinary and suspicious synthetic inputs against the default and each configured HTTPS policy in isolated workers. It sends nothing to the configured origins.
4. Only approve after reviewing the proposed service modes and exclusions. The operator-bound ticket expires in five minutes. Approval rebuilds the worker pools, compares file hashes, reruns validation and replaces the local selection file atomically. Existing work drains. **Preview rollback** prepares the previous selection for the same approval process. The last 20 approved operations are retained. Release-check and activation timestamps are separate.
5. Keep a new website private during review. HTTPS starts in blocking mode. To monitor before exposure, select the service, preview monitoring and approve. Custom blocks and listener admission still run. Review matches, test representative legitimate traffic, then preview and approve blocking. PL 1 and threshold 5 were observed in the installed package. Higher levels can increase false positives. Higher thresholds tolerate more score before blocking. A test that cannot demonstrate the requested decision prevents activation.
6. Keep exceptions narrow. One attack ID may be excluded per dedicated service policy at an exact simple route, optionally for just one ARGS name. Use **Preview restoring defaults** to remove the dedicated policy before deleting a listener. Up to eight dedicated policies are supported. Each uses two additional native processes. Allow capacity for the replacement pools during validation.

## Response policies and review decisions

Use **Settings → Ruleset management → HTTPS policy**. Existing service policies without an outbound value retain request-only inspection. An outbound threshold of 0 disables response processing. Select monitoring, set outbound to 4, and preview the service before enabling blocking. Read the disclosure and ordinary-response results. Unlike an inbound block, a withheld reply means the origin has already processed the request. Verify application side effects before retrying anything.

With response inspection enabled the listener asks the origin for identity encoding. The worker retains the same native transaction from request admission through response phases 3 and 4. Responses are buffered within the existing 4 MiB limit before delivery. The gateway compares the native buffer length with the received length. An encoded body or a length mismatch is an inspection gap. Blocking withholds it and monitoring allows it. There is no decompression or streaming fallback. Worker or IPC failure prevents delivery and retires the affected lease. Slow origins occupy inspection workers, so perform capacity testing before exposure.

**Threats & trends → Reviews** shows the latest 200 reviewed findings. Click a matched event and choose **Mark false positive** or **Confirm threat**. Use **Reopen** to return it for review. This records a label and audit entry. It never edits a policy. The restricted local review file contains an event identifier, service, rule IDs when available, decision, actor and timestamps. It omits client IPs, route fingerprints, headers and payloads. Unreadable review storage disables writes and raises a warning. Earlier raw events still expire normally.

**HTTPS traffic** separates country and network restrictions. The **Origin P95** drill-down reports upstream exchange failures, the TLS subset, outbound decisions and withheld responses for the selected window. This is separate from the front-end TLS handshake count, which remains unavailable.

## Dashboard evidence

Screenshots show the actual management renderer and measurements from a disposable loopback listener. The test uses temporary state, a test certificate, a separate origin and a management transport adapter. No synthetic records are imported into the running installation.

| Viewport | Measured document | Evidence |
| --- | --- | --- |
| 1920 × 1080 | 1920 × 1080 | [PNG](gateway-evidence/dashboard-1920x1080.png) |
| 1600 × 900 | 1600 × 900 | [PNG](gateway-evidence/dashboard-1600x900.png) |
| 1366 × 768 | 1366 × 768 | [PNG](gateway-evidence/dashboard-1366x768.png) |
| 1280 × 720 | 1280 × 720 | [PNG](gateway-evidence/dashboard-1280x720.png) |
| 390 × 740 | 390 × 1912 | Mobile scrolling allowed |

- Request totals and traffic bars use HTTPS minute buckets for 1h and hourly buckets for 24h, 7d and 30d. They include the current partial bucket. Older periods without a checkpoint cannot be recovered. Totals survive orderly restart. WAF blocks are a subset of blocked requests. Some decisions occur before a complete request exists, including source admission and invalid framing.
- Threats, details, latency distributions, IP counts and per-service activity use HTTPS records from the last 1,000 listener decisions across protocols since startup, capped at 30 days in the dashboard. Older detail may be unavailable even when totals remain. IP addresses are direct peers. A restart changes the keyed path fingerprints. Headers, raw paths, cookies, credentials, query strings and bodies are omitted. Exported events include IP addresses.
- WAF time includes queue and IPC and excludes origin wait time. Gateway time starts after TLS admission. Origin timing covers the forwarding exchange. CPU is sampled across consecutive Linux host readings. Disk and memory are host measurements. Refresh runs every ten seconds on visible overview pages.
- Threat matches are distinct logged attack IDs per request. Internal parser guards and score evaluation IDs can appear in the event detail without contributing to attack categories. The worker cannot report every unlogged match or guarantee complete inspection of a particular content format. Match history is resolved against the selected CRS version.
- Service checks show the last successful explicit probe in the current listener instance. A stale or failed check requires operator review. A healthy listener with blocking remains **Blocking · route unverified** until external routing and direct-origin controls can be established independently.

## Test record

[Full discovery results](gateway-evidence/regression.txt) · 482 passed, 9 skipped, no failures or errors in 412.109 seconds. Skips require opt-in native labs, disposable hosts or optional media tools. The standalone 12-test inventory and review run, both Playwright checks, signed release cycle, roadmap consistency and private package verification passed separately.

[End-to-end response tests](../scripts/test_live.py) use a disposable TLS origin. They verify that the origin sees one request, the WAF withholds the sample directory listing at outbound threshold 4, and the client receives it in monitoring or at threshold 5. They also verify identity negotiation, compressed-response gaps, safe replies, no response content in the event log and zero origin delivery on request blocks. The native cancellation test discards a worker awaiting the origin, then checks replacement on the next inspection.

[Signed release results](gateway-evidence/release.json) include both pool manifests. Rules 950130 and 959100 matched the directory-listing test on both CRS versions. The clean reply passed. An intentional edit to a staged rule after preview invalidated approval and preserved both selected worker pools and the last-update timestamp. A new staging cycle passed. Approval preserved the service policy. Recreating the isolated manager restored both selected pools from disk. Rollback restored the initial request-only and outbound manifests. The levelTests records show the same four decisions at PL 1 through 4 on the installed package. Ordinary traffic passed and both suspicious request and disclosure response were denied. These are native development tests and do not establish a general data loss prevention guarantee.

[32 isolated TLS observations](gateway-evidence/validation.json) include origin receipt, HTTP status, elapsed milliseconds, observed IDs, decision and verdict. All 20 expected rejections had zero origin receipts. Nine were WAF decisions, six listener policy decisions, three framing errors, one size refusal and one source quota refusal. All eight expected forwards received HTTP 200 after origin receipt. Four unscored samples reached the origin. These are URL and template indicators and two XML cases. They do not certify SSRF, SSTI or XXE prevention.

The initial run exposed a query containing a decoded line break followed by a header field that reached the origin. The listener now rejects that pattern before forwarding. The test also separated the CRS rejection of chunked GET from an accepted chunked JSON POST. A test-only HTTP responder replaced the generic stream echo for POSTs. The final scored cases had no false positives or false negatives. This sample cannot establish an application-wide error rate.

[Native tests](../scripts/test_crs_inventory.py) exercise chains, action-only IDs, metadata, duplicates, missing files, parser errors, native rejection, worker disagreement, checksum mismatch, argument exclusions, approval, rollback and aggregate expiry. [Browser and listener tests](../scripts/check_gateway_ops.py) verify four desktop viewport sizes, a mobile width, recorded counts, navigation, drill-downs, filtering and switching an isolated listener into monitoring. [Settings checks](../scripts/check_settings_ui.py) cover users and settings workflows.

Run from the repository root with project dependencies, the distribution CRS and ModSecurity installed. Browser tests also need Playwright Chromium. The signed release test requires outbound HTTPS and GnuPG. The two evidence scripts overwrite their repository evidence outputs and use disposable gateway state.

```sh
PYTHONPATH=.:scripts python -m unittest discover -v -s scripts
PYTHONPATH=.:scripts python -m unittest test_crs_inventory
PYTHONPATH=.:scripts python scripts/check_settings_ui.py
PYTHONPATH=.:scripts python scripts/check_gateway_ops.py
PYTHONPATH=.:scripts python scripts/check_crs_release.py
PYTHONPATH=.:scripts python scripts/review_build.py
```

The subsequent version and update-screen change passed 28 version and software tests plus the Playwright settings check. The full discovery results above predate this change.

## Open acceptance items

| Area | Limits and remaining work |
| --- | --- |
| Runtime evidence | The catalog applies to the selected worker pair. No direct inspection of the deployed processes. No exact effective or active count. Generic removal by tag, message or complex conditional updates cannot be resolved to definite per-request states. Optional Apache templates remain unloaded. Arbitrary nested includes and engine overrides are unsupported. |
| Coverage | Outbound inspection buffers bounded identity-encoded responses. It does not decompress or stream. No dedicated vulnerability intelligence feed, general XML protection guarantee or automatic virtual patch generation. One scoped exception per service. Exceptions must be tested on the chosen engine version. |
| Updates | Manual check with a seven-day warning. No scheduled revocation polling or separate signed revocation list. The signature check uses the published key and available revocation information. Preview uses two request inputs per host and policy plus two response cases where enabled. It cannot determine every behavioral change or exercise actual application workflows. Selection replacement is atomic on disk but power loss and concurrent administrative changes need more field testing. |
| Observability | No persisted raw event history or complete front-end TLS handshake failure totals. Reviews are bounded and have no external case-management integration. No full per-transaction anomaly score trace. Basic attention indicators are evaluated on demand and lack an incident lifecycle, adaptive baselines or a delivery guarantee. |
| Validation | Current tests do not prove robustness against all exploit variants, authentication abuse, normalization differences, multipart parsers, rate-limit bypasses or smuggling variants. They do not cover every control, accessibility mode or browser. Field routing, direct-origin bypass checks, recovery under load and independent security review remain open. |

## Exact change list relative to the beta.6 main branch

- BETA.md
- CHANGELOG.md
- FEATURES.md
- README.md
- docs/GATEWAY_ACCEPTANCE.md
- docs/MANAGED_ROADMAP.md
- docs/RELEASE_REVIEW.md
- docs/SETTINGS.md
- docs/TEST_INSTALL.md
- docs/build-subject.json
- docs/gateway-evidence/dashboard-1280x720.png
- docs/gateway-evidence/dashboard-1366x768.png
- docs/gateway-evidence/dashboard-1600x900.png
- docs/gateway-evidence/dashboard-1920x1080.png
- docs/gateway-evidence/regression.txt
- docs/gateway-evidence/release.json
- docs/gateway-evidence/validation.json
- pr0tect/activity.py
- pr0tect/gateway_metrics.py
- pr0tect/gateway_settings.py
- pr0tect/inventory.py
- pr0tect/live.py
- pr0tect/managed.py
- pr0tect/releases.json
- pr0tect/rulesets.py
- pr0tect/transport.py
- pr0tect/ui/activity.js
- pr0tect/ui/admin.js
- pr0tect/ui/listeners.js
- pr0tect/ui/managed.js
- pr0tect/ui/operations.css
- pr0tect/ui/operations.js
- pr0tect/ui/rulesets.js
- pr0tect/ui/settings.js
- pr0tect/waf.py
- pr0tect/waf_worker.py
- scripts/check_crs_release.py
- scripts/check_gateway_ops.py
- scripts/check_settings_ui.py
- scripts/install-service.sh
- scripts/lab_package.sh
- scripts/test_crs_inventory.py
- scripts/test_live.py

## Beta.19 intelligence acceptance

See [the isolated verification report](BETA19.md) for measured feed synchronization, service correlation, lab controls, browser evidence and unresolved limitations.
