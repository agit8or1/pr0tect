# pr0tect OS development tracker

As of 2027-01-02 · standalone appliance · RC1 remains on hold.

**10/53 task groups verified** · 23 in progress · 16 open · 4 blocked

`█░░░░░░░░░` 18% verified by group count.

**0/11 RC1 phases closed.** Build 43: [8/8 exact-image qualification checks passed](appliance/BUILD-43.md).

Counts measure the checklist groups below, not engineering effort or the probability of production readiness. Verified means the narrowly named scope has exact-image evidence, not the entire phase or release. In progress means partial implementation/evidence; open means remaining engineering or testing; blocked requires a stated external prerequisite. No phase closes while any group is unverified.

The earlier gateway application had [95/103 historical acceptance criteria verified](../docs/TEST_READINESS.md) on 2026-12-15; that separate score must not be presented as OS readiness.

## Phase progress

| Phase | Verified | Progress | In progress | Open | Blocked |
| --- | ---: | --- | ---: | ---: | ---: |
| P01 Management and networking | 2/5 | `████░░░░░░` | 1 | 1 | 1 |
| P02 Installer, console and operator UI | 3/7 | `████░░░░░░` | 3 | 1 | 0 |
| P03 Firewall, NAT and policy | 1/4 | `██░░░░░░░░` | 2 | 1 | 0 |
| P04 Suricata and threat intelligence | 0/4 | `░░░░░░░░░░` | 3 | 1 | 0 |
| P05 Monitoring, diagnostics and reporting | 1/4 | `██░░░░░░░░` | 2 | 1 | 0 |
| P06 DNS and DHCP | 0/3 | `░░░░░░░░░░` | 2 | 1 | 0 |
| P07 Inventory, CVEs and adaptive protection | 0/3 | `░░░░░░░░░░` | 1 | 2 | 0 |
| P08 VPN, accounts and certificates | 0/4 | `░░░░░░░░░░` | 3 | 1 | 0 |
| P09 Updates, backup, failsafe and OS hardening | 1/7 | `█░░░░░░░░░` | 4 | 1 | 1 |
| P10 Gateway protection and optional integration | 0/5 | `░░░░░░░░░░` | 1 | 4 | 0 |
| P11 Availability and release qualification | 2/7 | `██░░░░░░░░` | 1 | 2 | 2 |

## Current blockers

- **P01-02 Windows 10/11 Schannel, Edge and Chrome from permitted routed networks:** Build 41 passed actual BIOS/UEFI authenticated HTTPS on a 1,400-byte routed TAP path with upstream PMTU feedback suppressed. Native Windows 10/11 desktop browser verification remains pending. [Evidence / scope](https://github.com/agit8or1/pr0tect/actions/runs/53182436809)
- **P09-03 Signing continuity and authenticated upgrade/rollback:** Owner-controlled signing authority, compatible signed .p0u, positive GitHub/local A/B upgrade, retained settings/MFA and rollback. Build 42 rejects invalid signatures. Original signer unavailable. A new owner key only supports a separately provisioned trust cohort. [Evidence / scope](RC1.md)
- **P11-04 Physical hardware, Secure Boot and independent review:** Physical test systems, signed boot qualification, independent security assessor and artifact provenance; no self-approval. [Evidence / scope](RC1.md)
- **P11-06 Public front-page download and tracker:** Main now displays Build 41 via merged PR #28, while Build 43 is permanently published and indexed on development. Main still needs a reviewed current download link; PR #26 is closed unmerged and exact historical disposition PR #27 remains draft. Do not self-approve or bypass required checks. [Evidence / scope](https://github.com/agit8or1/pr0tect/pull/28)

## Complete task list

### P01 — Management and networking

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P01-01 Private HTTPS login, certificate fingerprint, TLS 1.2/1.3 and legacy rejection | Verified | Maintain exact-image regression; actual Windows clients are separate gates. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53237479615) |
| P01-02 Windows 10/11 Schannel, Edge and Chrome from permitted routed networks | Blocked | Build 41 passed actual BIOS/UEFI authenticated HTTPS on a 1,400-byte routed TAP path with upstream PMTU feedback suppressed. Native Windows 10/11 desktop browser verification remains pending. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53182436809) |
| P01-03 Dual-NIC DHCP/static setup, rollback and cold-boot persistence | Verified | Maintain both BIOS and UEFI regression. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130590) |
| P01-04 Management binding and access policy | In progress | Complete shared/dedicated/VLAN/VPN listeners, aliases/CIDRs, explicit WAN MFA/expiry, SSH controls, lockout diagnostics and audit. | [Link](RC1.md) |
| P01-05 Advanced interfaces | Not complete | Implement OPT, interface groups/descriptions, IPv6/PD, PPPoE, MTU/MSS/MAC, arbitrary VLAN parents, bridges, LACP, VIP, per-zone services and live graph/error evidence. | [Link](RC1-SCOPE.md) |

### P02 — Installer, console and operator UI

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P02-01 Optical installation and slot/disk readback | Verified | Keep BIOS and non-Secure-Boot UEFI evidence current. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53237479615) |
| P02-02 Installer consent, nonblank disk refusal and cancellation | Verified | Maintain eight exact-image safety cases. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130599) |
| P02-03 Default VGA console, enrollment and keyboard/menu navigation | Verified | Maintain both firmware paths and clean shutdown. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130597) |
| P02-04 Dashboard and navigation | In progress | Complete accessible sidebar, search, recents, breadcrumbs, per-user layouts, NOC views, drilldowns, filters and responsive workflow. | [Link](appliance/BUILD-41.md) |
| P02-05 First-run and service configuration wizards | In progress | Complete coherent console/web guided setup, destination verification, retry, tooltips and all VPN/service flows; conduct human usability review. | [Link](RC1.md) |
| P02-06 Real telemetry and operator incident workflow | In progress | Complete uptime, temperature, storage, CPU/RAM, WAN latency/jitter/loss, topology, talkers, apps, devices, evidence-linked threats and unknown/stale states. | [Link](ROADMAP.md) |
| P02-07 Accessibility and task-based UI acceptance | Not complete | Test keyboard, screen readers, 200% zoom, 390/1366/1920 widths, both themes, alert-to-policy drilldown and recovery. | [Link](RC1.md) |

### P03 — Firewall, NAT and policy

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P03-01 IPv4 default-deny, NAT and blacklist observe/block/restore packets | Verified | Maintain independent endpoint receipts and exact-image regression. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130713) |
| P03-02 Rules and aliases | In progress | Complete floating/interface rules, reorder/clone/move/bulk, labels, FQDN/URL/port aliases, negation, schedules, policy routing, state limits and counters. | [Link](RC1.md) |
| P03-03 NAT and multi-WAN routing | In progress | Complete outbound modes, linked forwards, 1:1, reflection, static ports, SNAT/DNAT, gateway groups and multi-WAN behavior. | [Link](RC1.md) |
| P03-04 Policy evidence and IPv6 parity | Not complete | Persistent rule identities/revisions, shadow/conflict diagnostics, packet explanation, retained diffs and independent IPv6 allowed/denied flows. | [Link](RC1-SCOPE.md) |

### P04 — Suricata and threat intelligence

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P04-01 Offline source catalog and reviewed protection UI | In progress | Complete live source health, categories, sync/failure/expiry, real policy enforcement and operator evidence. | [Link](appliance/BUILD-41.md) |
| P04-02 Suricata IDS/inline IPS | In progress | Complete per-interface IPS, presets and custom ET/local sources, SID controls, variables, suppression, thresholds, performance, versioned updates and benign/false-positive tests. | [Link](RC1.md) |
| P04-03 Threat feed ingestion and scheduled synchronization | Not complete | Complete authenticated/manual/scheduled feeds, credentials, licensing, dedup, freshness, expiry, exceptions and last-good restore for requested providers and custom sources. | [Link](RC1-SCOPE.md) |
| P04-04 GeoIP and reputation enforcement | In progress | Build40 verified blacklist packets; add GeoIP country map/list, v4/v6 direction/interface enforcement, observed coverage and safe restore. | [Link](appliance/BUILD-41.md) |

### P05 — Monitoring, diagnostics and reporting

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P05-01 Private source report import and persistence | Verified | Maintain viewer/origin denial, conflict handling and cold-boot persistence. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130859) |
| P05-02 Continuous monitoring and persistent events | In progress | Implement independent sampling, retention, searchable event/audit store, dedup, severity and escalation. | [Link](RC1.md) |
| P05-03 Reports and notifications | Not complete | CSV/JSON/PDF schedules; SMTP, syslog, SNMP, optional authenticated webhooks/Teams/Slack/Discord. Keep others optional and test delivery safely. | [Link](RC1-SCOPE.md) |
| P05-04 Network diagnostics and support bundle | In progress | Complete bounded ping, trace, DNS, capture, states, routes, neighbors, bandwidth, service control and redacted export. | [Link](RC1.md) |

### P06 — DNS and DHCP

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P06-01 Basic LAN DNS/DHCP and lease visibility | In progress | Complete independent resolver, per-interface pools, reservations, options, relay/PXE, lease history and conflict tests. | [Link](RC1.md) |
| P06-02 DNS filtering and secure resolution | In progress | Complete DNSSEC, DoT/DoH, conditional/reverse/override policies, DNSBL, cache/logging, feed freshness and upstream latency. | [Link](RC1.md) |
| P06-03 IPv6 DHCP and router advertisements | Not complete | Implement DHCPv6, RA, PD and dual-stack allowed/denied tests. | [Link](RC1-SCOPE.md) |

### P07 — Inventory, CVEs and adaptive protection

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P07-01 Offline CVE reference and selective inspection | In progress | Complete device/service/software discovery, inventory age, KEV/exposure matching, confidence and unknown coverage. | [Link](RC1.md) |
| P07-02 Virtual patch lifecycle | Not complete | Complete preview, approvals, versioning, validation, false-positive handling, retirement, rollback and real controlled enforcement. | [Link](RC1-SCOPE.md) |
| P07-03 Optional AI-assisted review | Not complete | Provider/model limits, scheduled/on-demand evidence-linked recommendations, bounded approvals, coverage and cost; forwarding independent of AI. | [Link](RC1-SCOPE.md) |

### P08 — VPN, accounts and certificates

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P08-01 WireGuard profiles and peer status | In progress | Build 43 passed real authenticated WireGuard handshakes, live counters, independent VPN-to-LAN deny/allow receipts and old-peer revocation on BIOS and UEFI. Complete multiple site/remote instances, split/full routing, QR/config download, permissions, reconnect and broader client interoperability. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53267188977) |
| P08-02 OpenVPN and IPsec | In progress | Build 43 passed fixed-peer OpenVPN TLS 1.3 authentication, live counters, default deny, explicit allow with independent application receipt, and replacement-certificate traffic rejection on BIOS and UEFI. Complete authenticated IPsec traffic, OpenVPN authenticated peer status, daemon failure/reconnect and broader client interoperability, site/remote tunnels, pools, routing and status/history. Build 43 failed XFRM interface creation on both firmware paths even with packaged dependencies. Build 44 boot-loader correction and capability qualification are running; no IKEv2 pass yet. | [Link](appliance/BUILD-44.md) |
| P08-03 Authentication and operator security | In progress | Complete web RBAC, TOTP recovery, FIDO2, LDAP/RADIUS/Entra optional, API tokens, session management and lockout tests. | [Link](RC1.md) |
| P08-04 Certificate and system administration | Not complete | Import/generate CA/certs, ACME auto-renewal, rotation, timezone/NTP, scheduler, storage, services and power/reset controls. | [Link](RC1-SCOPE.md) |

### P09 — Updates, backup, failsafe and OS hardening

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P09-01 Invalid update signature leaves installed slots unchanged | Verified | Maintain negative update test; this does not establish positive signed upgrades. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130587) |
| P09-02 GitHub and local update workflow | In progress | Complete authenticated discovery, channels, progress, scheduling, prebackup, compatibility, notes and history; test actual success and failure. | [Link](appliance/BUILD-41.md) |
| P09-03 Signing continuity and authenticated upgrade/rollback | Blocked | Owner-controlled signing authority, compatible signed .p0u, positive GitHub/local A/B upgrade, retained settings/MFA and rollback. Build 42 rejects invalid signatures. Original signer unavailable. A new owner key only supports a separately provisioned trust cohort. | [Link](RC1.md) |
| P09-04 Encrypted backups and migration | In progress | Scheduled off-device backups, full identity-aware restore, NIC remapping, pfSense/OPNsense mapping/diffs and isolated restore verification. | [Link](RC1.md) |
| P09-05 Failsafe boot | In progress | Last-known-good A/B image/config, watchdog, bounded trials, corrupt image/power-loss tests and console rescue for BIOS/UEFI. | [Link](ROADMAP.md) |
| P09-06 Failsafe configuration | In progress | Normalized diff, stale revision rejection, connectivity checks, timed trial, audit and power-interruption recovery without unauthorized forwarding. | [Link](ROADMAP.md) |
| P09-07 OS hardening and software supply chain | Not complete | Minimize privileges/packages/services, provision locked keys, SBOM, vulnerability remediation, integrity and package/provenance verification. | [Link](ROADMAP.md) |

### P10 — Gateway protection and optional integration

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P10-01 Reverse proxy and service wizard | Not complete | Real web/nonweb forwarding, destination checks, certificates, health, traffic and enforcement visibility with isolated fixtures. | [Link](RC1-SCOPE.md) |
| P10-02 WAF and optional TLS inspection | In progress | Complete policy/rule coverage, safe authorized TLS inspection, false positives, performance, certificate lifecycle and bypass controls. | [Link](RC1-SCOPE.md) |
| P10-03 Honeypots and defensive response | Not complete | Isolated decoys, approved defensive actions, emergency stop, anomaly detection and app controls; no mock production telemetry. | [Link](RC1-SCOPE.md) |
| P10-04 Traffic shaping and QoS | Not complete | Per-interface/zone/application shaping, priorities, fairness, saturation and latency evidence. | [Link](RC1.md) |
| P10-05 Optional fleet and MSP integrations | Not complete | Private scoped enrollment, standalone tests, optional OPNMGR/ClientSt0r/rem0te and reporting/posture; no external product required. | [Link](RC1-SCOPE.md) |

### P11 — Availability and release qualification

| Task | Status | Remaining work / maintenance | Evidence or scope |
| --- | --- | --- | --- |
| P11-01 Independent exact-image artifact re-download and trust comparison | Verified | Maintain exact binary hash, embedded source verification and inherited trust. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) |
| P11-02 High availability and failover | In progress | Complete sync, quorum/fencing, split-brain, VIP/state replication, automatic failback and disaster recovery. | [Link](RC1.md) |
| P11-03 Performance, soak and interoperability | Not complete | Dedicated multi-NIC throughput/latency, IDS/QoS/IPv6, sustained load, ISP failover, storage exhaustion and interop evidence. | [Link](RC1.md) |
| P11-04 Physical hardware, Secure Boot and independent review | Blocked | Physical test systems, signed boot qualification, independent security assessor and artifact provenance; no self-approval. | [Link](RC1.md) |
| P11-05 Permanent latest development ISO publication | Verified | Build 43 permanent public prerelease and both asset digests verified; maintain the latest download index for every subsequent qualified ISO. | [Link](https://github.com/agit8or1/pr0tect/actions/runs/53249058639) |
| P11-06 Public front-page download and tracker | Blocked | Main now displays Build 41 via merged PR #28, while Build 43 is permanently published and indexed on development. Main still needs a reviewed current download link; PR #26 is closed unmerged and exact historical disposition PR #27 remains draft. Do not self-approve or bypass required checks. | [Link](https://github.com/agit8or1/pr0tect/pull/28) |
| P11-07 Final RC1 and release acceptance | Not complete | All 11 phases and exit gates, two verified builds, production signing, support/recovery docs, maintainer approval and user installation authorization. | [Link](RC1.md) |

## Maintenance

Edit development-progress.json with evidence and a date, then run `python3 os/progress.py --write` from the repository root. CI checks that this page and the development README summary match. Keep the original RC1 scope and roadmap intact; this index groups those requirements and does not waive their acceptance gates. Update only exact verified claims. Optional integrations never block standalone installation or runtime.

[Full RC1 scope](RC1-SCOPE.md) · [Roadmap](ROADMAP.md) · [Readiness](RC1.md) · [Latest ISO](downloads/README.md)
