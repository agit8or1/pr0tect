# Archived local preview · 0.1.0-beta.10.dev.1

> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

This development checkout adds routing and intelligence to the managed gateway. It is unpublished. The running installation and GitHub update channel have not changed. Keep testing isolated from customers. The earlier [beta.9 report](GATEWAY_ACCEPTANCE.md) describes a different build.

## Route a tenant

Open **Protection → Routing map → Tenant networks and virtual IPs**. Find local addresses. Register an existing private IPv4 address on its actual interface, a tenant ID, a network ID and allowed client CIDRs. The optional firewall address documents the upstream NAT mapping. Registration never adds an address or modifies the firewall.

Under **Services**, create an HTTPS service. Expand **Tenant, HTTP route and backend pool**. Pick that network, specify a domain and select a path. Test and enable each service. Use an exact path for a single resource and a prefix for a directory tree. The gateway uses the longest matching path at a directory boundary, preferring an exact match at equal length. It preserves the original request path. A stopped more-specific route reserves its path.

- A frontend is shared by compatible HTTPS services on the same local IPv4 address, port, transport and interface. TLS SNI selects the certificate before the HTTP Host and path are checked. Unknown names and conflicting routes are rejected. A hostname on a frontend requires one tenant network and certificate across all paths. Plan certificate changes together.
- Each tenant CIDR restriction applies in addition to service access controls. Keep the service-specific WAF policy, hostname, TLS identity, rate limits and origin checks current. Do not use a shared frontend for clients without SNI.
- For HTTPS or terminated TLS, configure up to 16 private pool members with the same trusted origin identity. Round robin assigns equal turns. Weighted round robin uses 1–100 turns per member per cycle. A pool excludes failed members after health checks. With no healthy member, forwarding fails. A failed request is never replayed against another server. Health checks run periodically for pools and RD transports.
- Existing routes use the default bind and an implicit root prefix. The preview retains the 32-service limit. Tenant IDs group network records. Pools, checks, rules and TLS material remain attached to services. Administrators can manage every tenant. This is not a delegated tenant administration system.

## Firewall and RD Gateway

On pfSense or OPNsense, document the VIP and port on the firewall separately from the assigned private destination on the gateway. For a lab HTTPS forward, select the inbound test interface, source allowlist, TCP and destination VIP. Map to one gateway address and port, for example 8443. Preserve client IPs and route replies through the same firewall. Point all names on one shared endpoint to that same mapping. Restrict origins to gateway traffic, test direct access separately and keep management port 8787 private. No automated firewall or DNS changes occur.

Use **Set up a private RD Gateway** once per customer. Select a distinct tenant network and dedicated TCP endpoint, supply private client networks and choose an optional UDP port. Test TCP, review the pair and enable. For example, on a private test network use the following mappings. Public IPs are documentation labels only. Keep RD access behind VPN.

| Customer | Firewall VIP label | Assigned gateway IP | Listeners | Origin |
|---|---|---|---|---|
| A | 203.0.113.10 | 10.1.0.10 | TCP 443, UDP 3391 | 10.10.1.20 |
| B | 203.0.113.11 | 10.1.0.11 | TCP 443, UDP 3391 | 10.20.1.20 |

The wizard uses origin TCP 443 and UDP 3391. The destination selects the pair independently of SNI. Each UDP listener requires a matching live TCP parent, checks the client's address within that parent and tracks the UDP peer and TCP generation. Flows expire after 30 idle seconds. An IP does not identify an authenticated user. Clients sharing NAT within a tenant cannot be distinguished as desktop accounts here. Pass-through carries encrypted bytes. No HTTP inspection, desktop authentication or cross-node session failover is claimed. A successful TCP probe says nothing about UDP reachability.

## Threat intelligence

The gateway stores a SQLite index and private control file under its intelligence directory. The initial sync needs outgoing HTTPS and significant disk space. The measured index and source checkout occupy 2.7 GiB before future revisions and temporary downloads. Schedule jobs run serially in the managed gateway. First sync can delay later jobs. A paused feed keeps its last snapshot. Missed and interrupted jobs are retried on restart. **Schedules** controls interval, pause, resume, retry and immediate checks. Look at the timestamp of each source before relying on offline data.

| Default interval | Work |
|---|---|
| Hourly | CVE List V5, CISA KEV, AI when enabled |
| Two hours | NVD |
| Six hours | Latest stable OWASP release check and bundled pack verification. LTS remains available manually |
| Daily | FIRST EPSS, OSV PyPI, Debian, regression, optional Spamhaus DROP IPv4 |
| Weekly | Enterprise ATT&CK, full CVE and NVD reconciliation and SQLite integrity check |

The DROP job starts paused. Review licensing and access policy before enabling. Its records are informational. The index uses upstream identities, FTS search, source timestamps and revisions. NVD uses annual files and modified data with metadata digests. A failed file preserves its previous transaction. Whole-database replacement across all sources is not atomic. CVE List uses a Git snapshot and incremental differences. Digests and TLS alone do not constitute publisher signatures.

## Review and approval

1. In **Protection Gaps**, record the product, vendor, version, build and operating system. Import a top-level CycloneDX components or SPDX packages JSON list in its enclosing document, up to 500 entries and 128 KiB per request. Correlation uses product and vendor names plus supported exact versions and SemVer ranges. Build and OS fields are context. Review unknowns manually. The first 500 findings prioritize KEV. Gaps count affected service and advisory pairs even when mitigations exist. A path match cannot verify vulnerability remediation.
2. In **Managed Rules**, review the affected application, restrictions and vendor advice before proposing. Development pack v1 contains four signed path restrictions. Two relate to [Confluence setup](https://confluence.atlassian.com/security/cve-2023-22515-improper-authorization-vulnerability-in-confluence-data-center-and-server-1295682276.html) and [Jenkins HTTP CLI](https://www.jenkins.io/security/advisory/2024-01-24/). Two cover direct access to repository configuration and environment files. These assume root-context applications. Apply vendor fixes and remove sensitive files. Do not rely on path rules for other protocols, alternate application paths or complete CVE protection.
3. **Approval Queue** starts in manual mode. Automatic staging proposes a matching approved template. Automatic monitoring and blocking require a service-specific template and an explicit change to the human approval setting. Monitoring checks the existing request once without a second origin request. Blocking runs the deterministic managed matcher at the gateway. A separate process compiles and checks the proposal against native ModSecurity. The candidate never supplies executable instructions.
4. Promotion needs clean observations (default 500 samples over at least 24 hours), no shadow hits or slow checks, the UTC window, native controls and a healthy origin. Observation counters restart with the process. Sample count alone cannot establish traffic diversity. Use human review until the workload has been validated. Marking a false positive retires the rule. The supervisor checks deployed rules every minute and returns a rule to monitoring on a failed probe, increased latency or slow matcher. Emergency suspension disables managed and AI matching and returns blocking candidates to monitoring. It does not turn off CRS.
5. **AI rule assistant** starts disabled. See [quick setup](BETA14.md) for one-key testing. Configure two distinct model names on the loopback OpenAI-compatible endpoint at port 11434 or use OpenAI or Mistral with an administrator-supplied credential. The models receive public mitigation metadata and a proposed template and method. AI proposals always require human approval. Remote calls reserve the configured cents per call against the monthly allowance. Reservations do not measure provider billing. Protect the private control file and backups as credentials. Do not configure customer data as a model name.

The bundled pack uses a pinned development Ed25519 key. There is no independently reviewed production pack, remote distribution channel or independent pack rollback yet. CRS has its own signed update and rollback process. [CrowdSec AppSec rules](https://docs.crowdsec.net/docs/appsec/rules_syntax/) require separate compatibility review. The gateway does not import or execute CrowdSec YAML.

## Private development testing

The pinned application revision is `8ef3e8cfbef036b869f20690ecb506b6332c5f7b`. Never run the installer on a live gateway for development. To build an archive from this checkout for a disposable VM, use a private directory.

```bash
set -eu
umask 077
package=$(mktemp -d)
rev=$(python3 -c 'import json; print(json.load(open("docs/build-subject.json"))["revision"])')
git archive --format=zip --prefix="pr0tect-$rev/" -o "$package/source.zip" "$rev" pr0tect examples requirements.txt
cp scripts/install-service.sh scripts/lab_package.sh "$package/"
(cd "$package" && sha256sum install-service.sh lab_package.sh source.zip)
```

Verify the installer SHA-256 against `663f0895296fc4cf140ded675e16f30ac2c2ef48fe6d5fd2c3a4bf2e08a4bca3` from this checkout. On a disposable systemd guest only, the installer accepts the absolute path to those three trusted files in `PR0TECT_LOCAL_PACKAGE`. It verifies the package script and unpacked file inventory. OS and Python packages still need network access. Fresh systemd installs can opt into TCP 443 with `PR0TECT_BIND_443=1`. The normal service remains unprivileged. Use a high port and private firewall mapping unless the low-port service unit has been independently validated.

Back up the entire private gateway state and previous build before any migration. Existing listeners retain their settings. The network context file is separate from service JSON and must accompany it. Advanced routes require this version. Restoring only an older binary cannot recover them. A new SQLite database uses schema version 1. Protect the control file separately from the replaceable public feed cache. Test recovery on a copy. Avoid deleting the index while it is open.

## Local evidence · 16 December 2026

- The [real imported index](gateway-evidence/intelligence.json) passed SQLite quick_check and source totals after the incremental CVE import. CVE List contained 448,085 IDs including 19,537 rejected records. The index also held 444,546 NVD records, 1,828 KEVs, 428,382 EPSS scores, 706 Enterprise ATT&CK records, 26,636 OSV PyPI records, 88,982 Debian advisory and product pairs and 1,749 unique DROP IPv4 networks. These overlapping populations must never be added together. The latest delta added 31 CVE IDs. The cache is excluded from Git.
- A [scheduler restart test](gateway-evidence/schedule.json) queued KEV, reopened before dispatch, fetched the real catalog without a login and recovered all 1,828 records and the next execution time offline.
- [Real worker inventory and signed release test](gateway-evidence/release-development.json) recorded ModSecurity 3.0.12 with distribution CRS 3.3.5-2. Of 32 installed rule files, the inbound policy loaded 25. Seven response files loaded only with outbound inspection enabled. There were 634 parsed IDs including setup, 624 SecRule and 10 SecAction directives. The inbound configuration accepted files containing 536 IDs. Exact effective and active counts remain unavailable. PL1–4 contained 164, 51, 19 and 7 tagged IDs respectively, with 393 unclassified by level. The JSON includes overlapping category totals and hashes.
- Five packaged IDs explicitly reference three CVEs. The installed catalog contains 25 IDs categorized as remote code execution. A category or reference does not imply that a transaction ran a particular check.
- [Official CRS releases](https://github.com/coreruleset/coreruleset/releases) were tested in temporary pools. The [LTS rejection and recovery test](gateway-evidence/lts-rejected.json) selected 4.25.2. Both original pools passed the post-failure controls. ModSecurity rejected REQUEST-901-INITIALIZATION.conf at line 333 while parsing an XML target. The signed files were left intact. The separate latest channel successfully staged 4.31.0, rejected a modified file, switched the test workers and rolled back to 3.3.5-2. No installed rules were replaced.
- [32 isolated HTTPS cases](gateway-evidence/validation.json) included 20 blocks with no origin receipt, eight expected forwards and four unscored forwards. The SSRF indicator, template syntax, XML parser and XML declaration probes reached the origin. These observations do not establish coverage of those threats.
- Separate TLS origins verified certificate selection, SNI and Host disagreement, reserved paths, weighted routing and failover. The RD test used two loopback addresses and a single UDP client socket. It substituted the second interface alias in enumeration and remapped origin TCP 443 to a high loopback port. Both backends received only their own datagrams and returned replies from the right gateway IP. Native desktop clients, NAT appliances, literal TCP 443 and production systemd remain untested.
- Shadow controls included 100 legitimate requests and a simulated elapsed hour before automatic promotion. The managed path block prevented origin receipt. An HTTP 500 health probe then returned the rule to monitoring. The model tests used controlled HTTP replies and budget tests. No actual model, GPU or provider credentials were used.
- Playwright verified a [real CVE search](gateway-evidence/cve-search.png), KEV filter, linked records, scheduler edits, inventory, proposals, emergency suspension, network registration and the private RD pair wizard. The [routing map](gateway-evidence/routing.png) and dashboard captures show disposable services. Desktop sizes were [1280 × 720](gateway-evidence/dashboard-1280x720.png), [1366 × 768](gateway-evidence/dashboard-1366x768.png), [1600 × 900](gateway-evidence/dashboard-1600x900.png) and [1920 × 1080](gateway-evidence/dashboard-1920x1080.png). Browser tests used the managed request handler, without a public management socket. They do not exhaust every setting, provider failure or installation environment.

### Reproduce on an isolated development VM

Use a project virtual environment with the pinned dependencies, native distribution CRS and ModSecurity. Install Chromium and Playwright for browser checks. Run the optional network checks only with approved public feed access. The LTS test returns a failure on this native parser. The feed report requires a previously synchronized private test directory.

```bash
export PYTHONPATH=.:scripts
python -m unittest discover -v -s scripts
python scripts/review_build.py
python scripts/check_candidate.py 95c0b39aa0ca22ff8a8cd10979c51bfdd0beccfd "$(git rev-parse HEAD)"
python scripts/check_demo_install.py
python scripts/check_settings_ui.py
python scripts/check_managed_schedule.py
python scripts/check_intelligence.py "$TEST_FEED_DIRECTORY"
PR0TECT_TEST_FEEDS="$TEST_FEED_DIRECTORY" python scripts/check_gateway_ops.py
python scripts/check_crs_release.py --lts
```

The beta.9 updater staged this local candidate. The exact packaged ZIP also installed in an isolated home and passed the native engine startup and all 24 template controls. These checks do not provision an OS, change a running gateway or publish a GitHub release.

### Regression results

The final discovery run completed 511 tests in 424.400 seconds. 502 passed, nine were skipped and none failed. A later focused run passed all 18 tests, including the additional encrypted tenant transfer case added after discovery started. It rejected a mismatched tenant and restored both matching services disabled. The focused run overlaps discovery and should not be added to its total.

The following optional checks were skipped.

```text
test_ipsec (test_00_native.Native.test_ipsec) ... skipped 'Opt-in ESP-in-UDP lab'
test_nextcloud (test_00_native.Native.test_nextcloud) ... skipped 'Opt-in Nextcloud lab'
test_rdp (test_00_native.Native.test_rdp) ... skipped 'Opt-in native RDP lab'
test_vpn (test_00_native.Native.test_vpn) ... skipped 'Opt-in OpenVPN lab'
test_wireguard (test_00_native.Native.test_wireguard) ... skipped 'Opt-in WireGuard lab'
test_wordpress (test_00_native.Native.test_wordpress) ... skipped 'Opt-in WordPress lab'
test_read_iso_both_namespaces (test_appliance.Appliances.test_read_iso_both_namespaces) ... skipped 'Optional provisioning media dependency'
test_linux_container (test_container.ContainerTests.test_linux_container) ... skipped 'Needs a disposable Docker host'
test_install_and_restart (test_service_install.ServiceInstall.test_install_and_restart) ... skipped 'Disposable hosted service check only'
```

### Changed files since beta.9

```text
CHANGELOG.md
README.md
docs/DEVELOPMENT_GATEWAY.md
docs/GATEWAY_ACCEPTANCE.md
docs/LIVE_SERVICES.md
docs/MANAGED_ROADMAP.md
docs/OPERATIONS.md
docs/RELEASE_REVIEW.md
docs/SETTINGS.md
docs/TEST_INSTALL.md
docs/build-subject.json
docs/gateway-evidence/cve-search.png
docs/gateway-evidence/dashboard-1280x720.png
docs/gateway-evidence/dashboard-1366x768.png
docs/gateway-evidence/dashboard-1600x900.png
docs/gateway-evidence/dashboard-1920x1080.png
docs/gateway-evidence/intelligence.json
docs/gateway-evidence/lts-rejected.json
docs/gateway-evidence/release-development.json
docs/gateway-evidence/routing.png
docs/gateway-evidence/schedule.json
docs/gateway-evidence/validation.json
pr0tect/fabric.py
pr0tect/intel_feeds.py
pr0tect/intelligence.py
pr0tect/live.py
pr0tect/managed.py
pr0tect/managed_pack.json
pr0tect/migration.py
pr0tect/patches.py
pr0tect/releases.json
pr0tect/rulesets.py
pr0tect/ui/intelligence.js
pr0tect/ui/listeners.js
pr0tect/ui/managed.js
pr0tect/ui/operations.css
pr0tect/ui/operations.js
pr0tect/ui/rulesets.js
scripts/check_crs_release.py
scripts/check_gateway_ops.py
scripts/check_intelligence.py
scripts/check_managed_schedule.py
scripts/install-service.sh
scripts/lab_package.sh
scripts/test_fabric.py
scripts/test_intelligence.py
```
