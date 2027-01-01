# pr0tect OS roadmap

## UI first

**Next development priority, January 1, 2027.** Start with the overview and follow a real incident through diagnosis, change and verification. Complete that workflow before expanding the navigation. These are open requirements for M03–M12. Existing safety, qualification and release gates remain in force. See the [RC1 UI checks](RC1.md#ui-acceptance).

pr0tect must work as a standalone firewall with local administration and offline help. Fleet services, cloud accounts, AI, ClientSt0r, rem0te and OPNMGR are optional.

### First delivery sequence

1. **Overview.** At laptop width show the appliance, active configuration, management path, WAN quality and highest-impact issue above the fold. Give the largest panel to issues requiring action, with start time, affected services and a direct investigation link. Below it show traffic, VPN peers, protection coverage, feed freshness and recent changes on a shared time range. Distinguish stale, unavailable, disabled and healthy. Allow rearranging panels and restoring defaults.
2. **Navigation and visual design.** Use a collapsible sidebar with Overview, Network, Firewall, VPN, Protection, Diagnostics and System. Use consistent page titles, one primary action, searchable objects and commands, breadcrumbs and deep links. Preserve filters, time range and scroll position on Back. Use compact sortable tables for lists, side panels for inspection and dedicated pages for complex edits. Use readable typography, consistent spacing, labeled icons, light and dark themes, visible keyboard focus and status text alongside color.
3. **Why was this blocked?** Open a flow from an alert or device. Show original and translated endpoints, interface, rule, route, DNS and inspection evidence in order. Separate observed facts from simulated decisions and unknowns. Link to the responsible policy and its revision. Add a packet simulator, historical flow comparison, rule hits, last use, overly broad access review, MTU/MSS and asymmetric path diagnostics, and a redacted per-device report.
4. **Safe changes.** Keep edits in a draft. Show the before/after diff, affected devices, management access risk and required connectivity checks. Preview a proposed rule against retained flows and label missing evidence. Apply with a visible rollback timer, verify required paths and revert on failure. Show actor, outcome and recovery action in history. Allow comparison of any retained revisions.
5. **Guided setup.** Carry the same names and progress steps through installer, console and browser. Show detected ports and link state, validate LAN/WAN, VLAN, DHCP/static and management bindings, then present a reachable management URL. Give WireGuard, OpenVPN and IPsec separate guided setup, server and peer status, client configuration and troubleshooting. Show feed source, category, last successful sync, failures and enforcement state together. Show installed and available builds, GitHub and local update paths, verification, progress and recovery.
6. **Shared quality bar.** Support narrow screens, keyboard-only operation, zoom, screen readers, reduced motion and inline help. Handle loading, empty, stale, offline, denied, error and success states. Preserve safe input after errors. Never show fabricated metrics, working-looking placeholders or secrets in URLs. Enforce permissions server-side.

### Mandatory appliance safety gates — planned, not qualified

- **OS hardening:** minimize installed services and privileged paths; verify package/SBOM inventory, upstream security fixes, credential isolation, protected update keys, restrictive management defaults, kernel/service hardening and regression compatibility. Publish exceptions with rationale and review. No unsigned runtime updates.
- **Failsafe boot:** verify last-known-good A/B image and compatible configuration, bounded trial attempts, boot watchdog and authenticated health confirmation. Test corrupt image, interrupted writes, power failure, failed management/network health, rollback and local recovery on BIOS and UEFI. Never weaken update trust or management restrictions to recover.
- **Failsafe configuration:** compare a normalized running editor snapshot and draft, identify management risk, reject stale revisions, preserve nonsecret input, validate before applying, keep an authenticated timed trial, explicit revert, and recovery without the browser. Test actual lockouts, failed connectivity checks, reboot and power interruption; confirm the previous policy, routes and management access return without unauthorized forwarding. Add persistent audit and configuration recovery evidence. Browser source tests are not appliance recovery evidence.

### Additional feature backlog

The groups below extend existing milestones. Release labels guide sequencing only. Existing RC1 commitments keep their original gates.

- **OPS-01 · RC1 · M02/M03/M10.** Define required and forbidden connections, test them before and after changes and updates, and schedule continuous checks. Include critical business services. Add a bounded, privacy-controlled diagnostic flight recorder, backup restore verification and migration reports comparing imported pfSense/OPNsense policy behavior with proposed behavior.
- **REC-01 · RC1 safety work through 1.0 qualification · M02/M09/M11.** Harden the OS, verify A/B boot health, restore last-known-good networking independently of the UI, support watchdogs, read-only rescue and out-of-band recovery. Add encrypted off-appliance backups, scheduled isolated restores, replacement hardware NIC remapping, integrity monitoring, SMART, SSD wear, storage and UPS alerts. Exercise HA witness, quorum, fencing and scheduled failover drills.
- **WAN-01 · RC2 onward · M09.** Detect brownouts using per-provider loss, jitter and latency. Route by application, voice quality, cost and metered cellular/satellite allowances. Add per-application failover, SLA reports, public IP history, scheduled throughput tests and adaptive CAKE/FQ-CoDel shaping.
- **SEC-01 · RC2 onward · M05–M07.** Add passive device fingerprinting, LLDP, rogue DHCP/IPv6 router alerts, IoT isolation guidance, identity policies for Entra ID, AD and RADIUS, optional rem0te and SentinelOne posture inputs, quarantine with remediation access, ransomware containment and isolated decoys. Track DNS tunnels, observable encrypted DNS, external exposure, certificate inventory, ACME renewal and post-quantum migration readiness. Provide rehearsable emergency lockdown preserving recovery access.
- **NET-01 · 1.1 onward · M09.** Plan BGP with route filters and RPKI validation, OSPF, VRFs for overlapping networks, 802.1X, multicast and IGMP proxy, IPv6 prefix renumbering, transparent bridging and later VXLAN/EVPN.
- **MSP-01 · 1.1 onward · M10.** Add zero-touch provisioning, inherited templates, drift review, approved fleet emergency changes, scoped approvals, privacy-controlled technician recording, customer branding, scheduled executive reports, ClientSt0r tickets with diagnostics, lifecycle forecasts, historical security scores and opt-in anonymized threat sharing. Verify tenant isolation and standalone operation.
- **INT-01 · 1.2 onward · M05–M08/M10.** Build a network digital twin and historical timeline using retained topology, configuration and flow evidence. Map external dependencies and verified protection gaps. Offer optional local AI for evidence-linked troubleshooting, incident reports, observation-based least privilege and segmentation proposals. Require simulation, impact review and human approval before enforcement. Report incomplete historical coverage.
- **PLAT-01 · staged through 2.0 · M10/M12.** Provide OpenAPI, REST, webhooks, Terraform, Ansible, Git configuration review, Prometheus, Grafana, OpenTelemetry, NetFlow/IPFIX/sFlow, a mobile PWA, offline reference search, hardware compatibility and sizing benchmarks, air-gapped updates and a verified plugin catalog with scoped permissions.

## Build 19 management and RC1 preparation

Build 19 includes dedicated interface assignment, live adapter metrics, VLAN controls and named console accounts, mandatory TOTP for new operators, LAN-only viewer access, management time limits and local dashboard alerts. See [operator controls](appliance/README.md#operator-controls-on-the-development-branch). Track the owner-approved [RC1 checklist](RC1.md). Next steps include durable event retention, authenticated external delivery, protected secret storage, clock synchronization and tested factor recovery.

## Lab status

[Installer and upgrade](downloads/README.md) · [Validation](appliance/EVIDENCE.md) · [Operator guide](appliance/README.md)

| Milestones | Evidence and remaining work |
| --- | --- |
| M00–M03 | UEFI VM install, update, routing, firewall and NAT exercised. Physical install and recovery need testing. |
| M04–M06 | Lab sensor, CVE tooling and selective coverage examples. Feed freshness and coverage need field validation. |
| M07–M08 | Limited local recommendations and timed blocking. Autonomous AI rule publication remains out of scope for this pilot. |
| M09–M10 | Multi-WAN and migration drafts available. Real ISP failover, production HA and fleet acceptance remain open. |
| M11–M12 | Pending signing, independent review, hardware and operational qualification. |

The following design targets describe intended scope. Use the operator guide for current behavior and build inputs.


## BASE DECISION


Use Debian 13 Stable (trixie), minimal amd64, distribution-supported kernel, systemd, apt/dpkg, Debian live-build and a dedicated offline installer. Pin the codename and verified package snapshot per build. Refresh security fixes in subsequent builds. Never follow a moving stable alias in release CI. Confirm support at build time and schedule migration before end of support. Keep Debian compatibility and maintain a small pr0tect package overlay. Prefer this over maintaining a kernel fork. Debian fits the existing Linux gateway, nftables and Debian package tooling. Alpine adds musl compatibility testing, FreeBSD would change the Linux enforcement stack, and a rolling base increases appliance upgrade churn. Record this as an architecture decision with a supported engine/version matrix. Use signed project packages for necessary gaps, with ownership and security maintenance assigned. No mixed testing or unstable repositories.

## ROADMAP AND EXIT GATES


For each milestone create child work items with owner role, dependencies, size estimate after checkout, risks, schema/API/UI/CLI work, acceptance fixtures, migration and rollback, documentation, evidence and remaining limitations. Show critical path, open blockers, current milestone and next action in the project roadmap. Map OS work as a first-class track alongside existing product tracks. Keep proposed version labels separate from actual release numbers. Use gates instead of arbitrary calendar promises. Each gate requires all preceding safety prerequisites. Separate work in isolated labs may proceed while field evidence is pending.

## M00  Baseline and architecture | Engineering section 01

Inventory code and releases, run existing tests, record failures, define threat model, trust boundaries, supported platforms and storage budgets. Preserve current gateway functionality. Gate: reproducible baseline and traceability for every section.

## M01  Bootable OS prototype | OS A-C, sections 02-03

Build a real bootable hybrid ISO now. Boot offline with UEFI and BIOS in disposable VMs. Provide serial and local console, read-only hardware discovery, safe preview and the first inventory-to-policy demo. Gate: verified boot logs, no writes to host disks, no forwarding or WAN management and no impact on existing installs.

## M02  Install, enroll, update and recover | OS A-F, section 12

Build offline installation, persistent state, first-boot wizard, restricted management, signed A/B updates, restore and independent rescue. Gate: install with WAN disconnected, boot after removing media, survive interrupted update, recover failed boot and management lockout, restore on replacement VM. No inline testing before recovery works.

## M03  Core router and firewall | Sections 02, 04, 12

Implement interfaces, DHCP/DNS, zones, dual-stack filtering, states, routes, NAT and protected transactional changes. Gate: approved traffic passes, prohibited traffic fails, console and rollback survive reboot and bad policy, unrelated state remains intact.

## M04  Sensors and gateway | Sections 05, 10

Add passive Suricata, WAF integration, normalized flows and observability before lab-only inline IPS. Gate: prove visibility, direction, actual enforcement, explicit failure behavior and survival of sensor loss.

## M05  Intelligence and inventory | Sections 06-07

Build the complete local catalog, incremental/offline updates, asset identity, version history and exposure graph. Can develop in parallel after M00. Gate: reconcile source counts, recover interrupted imports and reproduce a historical exposure with missing data identified.

## M06  Adaptive coverage | Sections 08, 11

Compile scoped signature bundles, dependency closure and digital twin. Gate: Linksys lifecycle, mixed tenants, new assets, stale inventory, unrelated rules and overhead tests pass with no unexplained protection loss.

## M07  Behavioral defense | Sections 10-11

Add baselines, historical correlation, egress learning, risk and bounded response leases. Gate: prove benign scheduled activity, suspicious synthetic events, expiry, alert grouping and safe rollback. Observe first.

## M08  AI-assisted protections | Sections 09, 12-13

Enable optional model proposals, structured validation, monitor-only testing, approval and canaries. Gate: all-disabled tests pass, hostile data cannot cause privileged changes, model output cannot bypass deterministic policy and no unapproved enforcement occurs.

## M09  Advanced networking and availability | Sections 04-05, 14

Complete VPN, routing, multi-WAN, QoS, HA, application policy, optional inspection and privacy controls. Gate: measure failover, failback, queue overload, tunnel loss, split-brain recovery and management continuity.

## M10  Fleet and operator tools | Sections 14-15

Finish tenant management, optional integrations, reporting, policy hygiene, support tooling and sizing. Gate: test disconnected and mixed-version sites, tenant isolation, duplicate/revoked actions and a full incident lifecycle.

## M11  Release candidate ISO | OS A-F, section 16

Bundle all accepted features into the same installable ISO. Validate clean installs, upgrades, compatibility, recovery, package provenance, offline use, capacity and documentation. Gate: independent review, reproducible build evidence, signed artifacts in an authorized release environment, no unresolved release blockers. A bootable prototype alone is insufficient.

## M12  Pilot, general availability and maintenance | Section 16

Prepare a controlled opt-in progression from passive observation to a lab VLAN, limited site and wider rollout. Require separate owner authorization for field work and release. Record field evidence, regression and rollback outcomes, support window and upgrade path. Maintain security updates, hardware compatibility, feed adapters and next Debian migration. Never mark production-ready from CI alone.

## SPECIALIZED OS BUILD CONTRACT


OS A  Deliverables and build system
Add a version-controlled OS build tree, e.g. os/ with package definitions, manifests, live-build configuration, hooks, installer, systemd units, first-boot console, recovery, update client, VM fixtures and CI. Expose documented one-command targets such as make os-iso, os-test, os-upgrade-test and os-release-check. Implement the targets. Run privileged image building only inside an isolated disposable builder. No writes to development host disks, bootloader, routing or firewall. Pin toolchain, repository metadata, dependencies, checksums, build epoch, locale and architecture. Reject unverifiable inputs. Record package origin, firmware licensing and source obligations. Rebuild twice in clean environments, investigate differences and document unavoidable signing differences.

Output dist/pr0tect-os-<version>-amd64.iso, SHA256SUMS, detached signature, SBOM, build provenance, package/firmware manifest, release notes, recovery guide, signed update bundle and test report. Use separate clearly labeled development keys for lab artifacts. Release keys remain outside source, ISO and ordinary CI. Block release on absent signing or failed verification. No embedded customer data, shared credentials, private keys, API tokens, SSH identity or cloned machine ID. Provide redistribution notices, corresponding source where required and clear project branding independent of Debian endorsement.

OS B  Complete offline experience
Ship bootloader, kernel, firmware permitted for redistribution, drivers, root images, installer, local web assets, console, firewall, gateway, inspection engines, approved optional packages, dependencies, offline help and rescue tools on the ISO. No netinstall, external CDN, mandatory DNS, registration, model download or package fetch needed to install and run core services. Include a dated, verifiable baseline of redistributable public intelligence and signatures with freshness labels and full offline import capability. Account for database size, large-file support and installation storage. List exact omissions for restricted feeds. Never imply the bundled snapshot is current. Local models and private feeds remain optional imports.

Provide boot options for install, safe live evaluation, serial console, media verification, hardware diagnostics and rescue/restore. Live mode defaults to no forwarding, no automatic disk mounts or writes and no management exposure until locally configured. Production live routing requires explicit separate setup. Support UEFI/GPT, legacy BIOS where tested, and a verified Secure Boot chain using supported signed components including custom boot artifacts as needed. Validate kernel, initramfs and root integrity. Do not claim Secure Boot or verified boot on untested paths. Never require disabling signature checks as a workaround.

OS C  Installer and onboarding
Headless text UI and serial console first. Detect CPU, RAM, disks by stable ID, storage controllers, TPM, NIC drivers, MACs, link speed and virtualization. Test VirtIO NIC/SCSI, common Intel and Realtek adapters, NVMe, SATA, multiple NICs and single-NIC VLAN trunk with explicit configuration. Include QEMU guest agent optionally for Proxmox with restricted access. Display unsupported hardware, driver gaps and sizing warnings. Offer small, standard and high-throughput profiles with independently selectable telemetry and inspection. No desktop environment or unnecessary daemons.

Require explicit disk identification, capacity and data-loss confirmation, exclude installation media, never auto-select an ambiguous target. Test destructive steps only against disposable test disks. Offer validated signed unattended provisioning with exact target identity and one-time enrollment, disabled by default. Use EFI/boot as appropriate, two independently bootable read-only root slots, separate persistent config/identity and bounded telemetry storage, with quotas and reserved recovery capacity. Offer encrypted persistent data using established system tools, optional TPM enrollment, tested recovery key export and documented unattended reboot tradeoffs. Never rely on TPM availability for recovery.

First boot generates unique keys, secrets, machine ID and enrollment credentials locally. Show NIC identification by MAC, link and blink where supported. Require confirmation of WAN/LAN/management mappings and detect subnet conflicts. DHCP server stays off until approved. Offer dedicated management, local HTTPS bootstrap with fingerprint and single-use expiring credential, forced admin setup, MFA enrollment and emergency recovery codes. Support time zone, NTP, DNS, hostname, WAN addressing, VLANs, update channel, storage retention, backup and import preview. Handle incorrect RTC and disconnected setup without bypassing TLS. Bind management only to approved networks. SSH off by default, optional key-only time-limited support. Provide clearly labeled simulator, IDS, Gateway and Firewall roles with guarded transitions.

OS D  Appliance hardening
Default-deny host services, dedicated service identities, systemd hardening, AppArmor where compatible, read-only root, minimal capabilities, restrictive file modes, controlled writable paths, signed packages, protected secret storage and redacted diagnostics. Verify privilege boundaries with tests. Protect early boot before interfaces forward traffic. Load a minimal safe policy independently of databases and models. Use startup ordering, readiness probes, watchdogs, rate limits, bounded logs and priority for forwarding over background work. Prevent disk exhaustion from breaking recovery. No routine remote root login or cloud dependency.

OS E  Updates and disaster recovery
Separate OS, application, schema, rules and intelligence versions with a compatibility manifest. Build an image-based A/B update path using a maintained framework such as RAUC after validating bootloader compatibility. Verify trusted signatures, hardware identity, target version, space and rollback compatibility before writing inactive slot. Support offline media, staged channels, maintenance windows, key rotation/revocation, anti-downgrade with explicit authorized recovery, interrupted downloads and power loss. Preserve last-good slot until watchdog confirms boot, forwarding, management, DNS and required services. Failed boots automatically revert after bounded retries. Never destroy the sole compatible database during migration. Use expand/contract migrations, tested consistent snapshots and actual rollback of incompatible persistent state. Reconcile newer deny policies, expired leases and security revocations before restoring service.

Local and serial recovery must work without web UI, WAN, DNS, AI or central management. Include restore previous configuration, revert slot, repair interface assignment, disable pending changes, recover administrator with authenticated local process, export encrypted backup and sanitized diagnostics, restore to new hardware with NIC remap and explicit factory reset confirmation. Never install an unrestricted firewall as recovery. Test scheduled encrypted backups, key recovery and full bare-metal restore procedure. Keep identity handling explicit for replacements versus clones.

OS F  Proxmox and hardware acceptance
Provide exact VM creation instructions for q35/OVMF and tested legacy BIOS, VirtIO, isolated management/LAN/WAN bridges, boot order, console, guest agent, disk sizing, snapshots and restore. Never bridge the test WAN to a real customer network. Test link rename, missing NIC, changed MAC, no disk, too-small disk, competing disks, low RAM, clock skew, bad media, corrupted slot, power loss and failed update. Verify hybrid USB and physical NIC operation on authorized spare hardware before claiming hardware support. Optional QCOW2 and other images may follow the ISO. ARM64 is a later compatibility target with separate evidence.

pr0tect | Complete implementation assignment for Claude Code
Repository: agit8or1/pr0tect

Implement this in the existing project. Start by inspecting the checkout, then write and test working code in the same session. Continue through the phases in dependency order. Keep the entire scope in a durable implementation ledger so later sessions can resume. A plan, UI mockup, generated roadmap, or single demonstration does not complete the assignment.

## PRODUCT CONTRACT


Preserve pr0tect Gateway as a fully supported standalone HTTPS gateway and WAF. Add pr0tect Firewall as an explicit opt-in appliance mode with the same gateway available. Include passive sensor and simulation modes for evaluation. Support self-hosted operation without a paid feed, cloud account, GPU, per-device license or LLM. No mandatory subscriptions, feature paywalls or outbound telemetry. Retain the project's license and audit third-party terms before distributing any component or feed.

Maintain a full local vulnerability catalog. Load only relevant specialized protections on each inspection path. Keep universal protections and conservative coverage for uncertainty. Analyze traffic continuously using local software. Use AI periodically for difficult analysis and defensive rule proposals. Never require model inference for a packet, connection, alert, block, recovery, feed sync or ordinary policy change. Every action must be explainable, bounded, reversible and attributable.

01  Repository and release discipline

Read the current AGENTS.md, CONTRIBUTING.md, SECURITY.md, docs/ENGINEERING.md, docs/UPDATE_CHANNELS.md, docs/OPERATIONS.md, docs/DEVELOPMENT_STATUS.md and applicable nested instructions. Record branch, HEAD, worktree state, installed versions and running development jobs. Preserve uncommitted and concurrent work. Use an isolated feature branch/worktree where necessary. Never interrupt active instances or rewrite history. Follow the current release process when publication is separately authorized. This assignment authorizes development and isolated testing only. Do not publish, deploy, change host networking, access customer traffic or alter a live gateway.

Trace the existing implementation before choosing libraries. Inspect docs/roadmap.json, scripts/dev_status.py, pr0tect/baseline.py, pr0tect/restrictions.py, docs/FIREWALL_PREVIEW.md, existing advisory sync, managed routes, virtual patches, AI roles, tenant boundaries, agent, scheduler, evidence, update and recovery mechanisms. Locate renamed equivalents. Extend common services and current UI. Preserve P2-09 baselines, P3-07 retrospective analysis, P4-11 AI roles, P6-12 integration contracts, F4-06 appliance previews and F6-04 provider controls. Distinguish offline previews, listener restrictions, external firewall requests and native packet enforcement in code and UI.

Use stable new roadmap IDs without renumbering existing items. Update canonical sources and regenerate derived files with project tooling. Record separate development, test, pilot and production evidence. Never assign field credit from fixtures. Maintain a section-to-issue-to-code-to-test matrix for this entire prompt. Keep a checkpoint after each working slice with exact commands, results, migrations, recovery steps, blockers and next unfinished item. Resume by checking actual changes and evidence. Continue independent work through blockers. Never silently drop a requirement.

02  Architecture and trust boundaries

Use minimal supported Debian Linux for the appliance where compatible. Prefer nftables/conntrack, Suricata, optional Zeek, existing WAF, Unbound, WireGuard, strongSwan, FRRouting, Keepalived and conntrackd. Evaluate capability and licensing against pinned supported versions. Maintain the existing lightweight gateway database path. Offer PostgreSQL for appliance configuration, inventory and intelligence, optional ClickHouse for high-volume telemetry, bounded local storage for small installations. Avoid duplicate authorities for policy. Document alternatives and migration impact.

Separate unprivileged management/API, inventory, feed import, telemetry, local analytics, AI workers, deterministic policy compiler, restricted enforcement helper and independent recovery watchdog. Only the narrowly privileged helper may apply validated signed plans through typed operations. No arbitrary commands, file paths, rule text or scripts through privileged RPC. Authenticate local peers, validate authorization again at execution, use least privilege, service sandboxing, resource limits and bounded queues. Separate management and data networks. Loss of UI, analytics, database, cloud, integrations or AI must leave the last committed firewall operational.

Use tenant/site/zone/sensor identifiers throughout, including keys, queues, caches, exports, backups and model context. Handle overlapping customer address space. Use immutable versioned desired and observed state, atomic compare-and-swap, idempotent jobs and reconciliation. Model assets, identities, interfaces, flows, NAT mappings, services, exposures, advisory revisions, evidence, applicability, rules, policies, approvals, deployments, leases, health checks, exceptions and incidents. Provide schema migrations, constraints, retention, pagination, API versioning, RBAC, audit events and rollback for each vertical slice.

03  Safe first milestone

Build a working read-only path first. Import a synthetic inventory, advisory snapshot and signature metadata. Compute applicability by direction, show reasons and gaps, render a candidate policy, compare it with the current policy, simulate outcomes, and persist the audited version. Demonstrate an absent Linksys product, a newly observed Linksys device, stale inventory and removal after verification. Include an API, UI, automated tests and a repeatable demo. Confirm existing gateway install, upgrade and routing still pass. Then continue to native enforcement in disposable isolated VMs with console access.

04  Firewall and networking

Implement separate input, forward and output policies, stateful IPv4/IPv6, zones, interface groups, VLANs, bridges, bonds, aliases, dynamic address sets, schedules, ordered rules, states, counters, logs, reject/drop, connection limits, anti-spoofing and rate controls. Support source/destination NAT, masquerade, 1:1 NAT, port forwards, hairpin NAT, policy routing, static and optional dynamic routing, multiple WANs, weighted balancing, sticky sessions, health probes and failover. Handle required ICMP/ICMPv6, neighbor discovery, path MTU, DHCP, DHCPv6, router advertisements and delegated prefixes. Provide optional DHCP services, reservations and local DNS. Prevent unintended IPv6 escape paths. Support explicit per-WAN private and special-use egress restrictions with approved private uplink, VPN and internal exceptions. Avoid blindly blocking legitimate routed private networks.

Provide WireGuard and IPsec site-to-site and remote access, key/certificate lifecycle, per-peer policy and revocation, route leak prevention, split/full tunnel options and DNS policy. Add QoS, shaping, per-tenant/device limits, VoIP prioritization, bandwidth forecasts and ISP latency, jitter, loss and availability reporting. Show original and translated tuples, effective rule order, asymmetric routing limits and behavior of established states. Never flush unrelated tables or global states. Require explicit scoped approval to terminate existing sessions.

New appliance setup requires explicit interface mapping, console recovery and policy preview. Default deny unsolicited inbound and unapproved inter-zone forwarding on new configured appliances. Do not silently tighten existing installations. Prevent WAN management exposure by default. Keep administrative, synchronization and recovery paths explicit and testable.

05  Inspection and application protection

Integrate Suricata passive IDS first, then explicit inline IPS using supported Linux mechanisms. Detect kernel and engine capabilities. Document packet ordering relative to NAT, conntrack, tunnels, WAF and flow offload. Prevent acceleration from silently skipping required inspection. Validate symmetric flow visibility, fragments, retransmissions, VLANs, encapsulation and NIC offloads in the lab. Avoid duplicate inspection and double-counting. Define per-zone, administrator-approved behavior for queue exhaustion, sensor failure and maintenance. Keep base firewall policy enforced in every case. Surface bypasses and packet drops immediately. Never silently switch failure behavior.

Use suricata-update or supported equivalents with an isolated staging directory. Import ET Open and configurable licensed sources. Maintain separate local rules, SID namespace, revision history, dependency graph, categories, threshold controls, overrides and source provenance. Test exact engine/config compatibility, reload with memory headroom, confirm active revision and counters, restore previous rules on failure. Isolate policies per inspection scope where supported. Where one sensor sees many tenants, use safe union coverage plus verified scope constraints or separate instances. Never suppress another customer's coverage to optimize one tenant.

Collect EVE JSON, flow records, firewall decisions, DNS, TLS metadata, VPN, gateway and optional Zeek/NetFlow/IPFIX events. Normalize event time, sensor identity, direction, bytes, outcome, sampling and evidence quality. Correlate flows across engines and NAT. Distinguish alert, attempted block, confirmed enforcement and unknown outcome.

Preserve hostname routing, verified origin TLS, OWASP rules, route-specific WAF policies, custom checks, virtual patches, rate controls, agent workflows and certificate management. Add application-aware policy, certificate expiry and issuer monitoring, encrypted-flow metadata analysis, DNS security, DNSBL, domain reputation, approved resolver policy and detection of unauthorized encrypted DNS, VPNs and remote administration tools where observable. Include shadow IT and configurable data loss prevention using approved classifications and metadata. Report uncertainty for shared infrastructure, QUIC, ECH and opaque payloads. Selective TLS inspection must be explicitly authorized for managed scopes with protected CA keys, exclusions for sensitive or pinned traffic, documented consent, rotation and revocation. Never silently downgrade TLS. Do not promise payload visibility where none exists.

06  Complete local intelligence catalog

Bootstrap all available public CVE years, including historical and revised records. Retain rejected, withdrawn, disputed and superseded status with history. Track reserved or unavailable records only where published. Import CVE Program/CNA records, NVD, CPE dictionaries and match criteria, CWE, CVSS vectors and versions, CISA KEV, FIRST EPSS daily probability and percentile history, vendor advisories, OSV, GitHub Security Advisories, relevant distribution advisories, optional CSAF/VEX and MITRE ATT&CK mappings. Support CycloneDX and SPDX inventories, package URLs, aliases and vendor backports. Add separate reputation data from abuse.ch, Spamhaus, optional TAXII/STIX feeds and local observations. Respect access terms, attribution, API quotas, retention and redistribution restrictions. Provide bring-your-own credentials where required. No scraping restricted sources.

Preserve raw permitted snapshots or hashes, upstream IDs, publication and modification times, ingestion time, provenance, schema version, license, confidence, source conflicts and supersession. Normalize affected product/version ranges, platforms, prerequisites, fixed versions, exploit status, network reachability requirements, references, mitigations and mappings to signatures and assets. Never collapse conflicting evidence into false certainty. Use ecosystem-specific comparison semantics, inclusive/exclusive boundaries, CPE AND/OR trees and environmental prerequisites. Distinguish severity, observed exploitation, forecast probability, local applicability and actual exposure.

Implement resumable pagination, overlapping delta windows, deduplication, late corrections, backfill, transactional checkpoints, rate limits, jitter, retry budgets, quarantine and periodic full reconciliation. Validate source identity, signatures/checksums when available, size, decompression limits, schemas, timestamps and suspicious count changes. Prevent arbitrary URL fetches, internal network access and untrusted redirects by importers. Keep previous verified snapshots on failure. Support signed offline import/export and provenance verification. Show completeness per source/year, missing intervals, last successful sync and freshness. Never claim full coverage during partial imports. Recompute affected mappings and historical exposure on revisions, retractions and inventory changes. Keep the full searchable catalog outside packet-processing memory.

07  Asset identity and exposure

Combine passive DHCP, ARP/NDP, DNS, flow, TLS and protocol observations with administrator declarations, authorized agent inventory, rem0te, ClientSt0r, OPNMGR, virtualization, container and cloud inventory. Include appliances, IoT, software, firmware, libraries, operating systems, patch state, end-of-life status, owners, business role, criticality and dependencies. Detect unknown devices, conflicting identities, IP reuse and asset changes. Track first/last seen, source, time validity and confidence for every claim. Do not equate IP with device identity. Support roaming, temporary IPv6 addresses, ephemeral workloads and shared proxies.

Build a time-versioned topology and reachability graph from configurations, routes, ACLs, NAT, load balancers, tunnels, public listeners and observed dependencies. Show Internet, internal, lateral and outbound paths and unobserved segments. Distinguish a product installed from a vulnerable service reachable through a particular sensor. Preserve historical snapshots. Surface blind spots and recommend sensor placement. Use authorized inventory and synthetic lab evidence only.

08  Asset-aware signature compiler

For every rule revision record vendor/product/version predicates, protocol, service, direction, target role, inspection point, prerequisites, dependency producers and consumers, tenant, exceptions and evidence. Classify as universal, applicable, conditional, dormant or unknown. Keep universal malware, command-and-control, generic exploit, protocol anomaly and baseline protections. Keep ambiguous, shared, dependency-critical and unknown rules conservatively available. Restrict activation by verified path, protocol, zone, asset and direction. Maintain transitive dependencies including flowbits, xbits and parser requirements. Never infer applicability from a vendor substring or CVE reference alone.

Example: if fresh authoritative inventory and path evidence exclude Linksys targets behind this interface, unload purely inbound Linksys-target signatures there. Retain generic and relevant outbound detections, unrelated shared checks and other tenants' coverage. If inventory is incomplete, a new device appears or confidence expires, restore conservative coverage immediately. Pre-stage safe fallback bundles and activate before publishing new services where controlled. A quiet network is not proof of absence. Verify patch status, backports, other affected assets and dependency closure before retirement. Require review for broad protection reductions. Never disable a rule solely due to low hits, expense or model opinion.

Show why each rule is active or dormant, evidence freshness, next reevaluation and manual scoped overrides with owner, reason and expiry. Display unique totals, overlapping reasons separately, memory, CPU, packet loss, reload cost and measured throughput. Do not infer speedup from rule counts.

09  AI-assisted virtual patching

Trigger on new or revised applicable advisories, changed exposure, new software, confirmed gaps, complex incidents or scheduled review. Prefer an existing validated control. Determine affected version, path, prerequisites and observable evidence. Classify network-preventable, partially mitigable, detectable only, endpoint fix required or unknown. For local-only, opaque or unobservable issues, issue a remediation task and honest limitations. Never invent a network signature from severity, keywords or a CVE description alone.

Use bounded provider-neutral roles for evidence gathering, drafting, independent review, compatibility and incident explanation. Support local and explicitly opted-in hosted models, per-tenant routing, no-provider mode and budget ceilings. Use trusted advisory references, approved defensive patterns and sanitized synthetic fixtures. Produce structured proposals for Suricata signatures, existing WAF checks, rate limits, DNS policies, service restrictions and compensating controls. A deterministic renderer owns engine syntax. Record evidence references, advisory revision, intended scope and direction, required visibility, conditions, action, expiration, expected benefit, predicted false positives, resource budget, dependencies, tests and rollback. Record provider/model, template and input hashes, reviewer disagreement and decision. Never generate exploit code or test against live targets.

Treat all advisories, logs, payloads, DNS names, certificates, tickets, model outputs and imported content as untrusted data. Isolate models from privileged tools, network fetches, shell, signing, secrets and live control APIs. Enforce schemas, allowed operators and complexity limits. Reject arbitrary code, includes, paths, unknown fields, unsafe expressions, expensive patterns and unsupported engine features. Redact credentials, PII and raw payloads before any inference. Never send customer data to a hosted provider by default. Make budgets, retention, caching and deletion visible. Budget exhaustion or model outage queues or skips proposals without affecting protection. A second model is advisory only.

10  Traffic analysis, NDR and retrospective review

Use continuous local counters and streaming statistics. Measure protocol, ports, peers, new destinations, frequency, connection failures, duration, direction, bytes, transfer ratios, DNS characteristics, TLS metadata, route, method, response, identity, application and device role. Evaluate per customer/site/VLAN/asset/user/service and peer group. Compare 5-minute, hourly, daily, 7/30/90-day windows, hours of day, weekdays, holidays, maintenance, month end and known backup schedules. Start with interpretable robust statistics, minimum sample sizes and confidence. Optional local ML must demonstrate value over the baseline. Distinguish missing telemetry from zero traffic. Handle late, sampled, duplicated and skewed data.

Protect learning with clean approved windows, immutable versions, bounded adaptation, drift warnings, review before replacing trusted baselines and exclusion of incidents, maintenance distortions and quarantined activity. Show what changed, expected range, data quality, relevant policy and supporting events. Flag unusual uploads, new geographic destinations, IoT drift, unexpected server egress, suspicious periodic traffic, DNS abuse, unauthorized remote tools, outbound SMB, lateral activity, ransomware indicators and anomalous encrypted volume. Group related events into incidents, deduplicate, throttle notifications and retain evidence. Geography or a new destination alone is insufficient to block.

Maintain local risk scores from 0 to 100 for assets, connections, destinations and findings. Record versioned factors, caps, provenance, confidence, decay, correlation and deduplication. Include KEV, EPSS, severity, asset criticality, reachability, patch evidence, protection gaps and behavior. Do not count repeated copies of one feed as corroboration. Initial configurable bands: 0-19 monitor, 20-39 enhanced logs, 40-59 alert, 60-79 priority investigation, 80-89 eligible for temporary scoped restriction, 90-100 eligible for approved containment. Calibrate with data. Score alone never authorizes disruption. Explicit deterministic deny rules work independently.

On new or revised intelligence, search retained DNS, TLS, flows, firewall, WAF, IDS and endpoint records against inventory and policy valid at event time. Report earliest/latest possible matches, affected assets, follow-on activity, visibility gaps and next steps. Distinguish leads from confirmed incidents. Do not claim metadata replay proves a payload match. Bound retrospective jobs and prioritize active forwarding.

11  Egress learning, policy digital twin and hygiene

Offer Learn for seven days, review dependencies, simulate, approve, monitor and enforce. Learning must never relax existing controls. Suggest scoped policies for printers, VoIP, cameras, NOC displays, guest devices, workstations, domain controllers, database servers and other roles. Include DNS, NTP, updates, approved vendor traffic, SIP/RTP, collaboration media, remote support, Internet-only guests, management and emergency access. Detect private destination leakage on WANs while preserving approved internal routes. Do not treat observed traffic as automatically legitimate. Include time-limited vendor exceptions and periodic owner recertification.

Build a versioned offline twin of interfaces, routes, zones, NAT, states, VPNs, WAN failover, services, dependencies, sensor capabilities and effective policies. Use the same policy representation as enforcement. Compare old and proposed decisions using 30 days where available, synthetic must-pass/must-deny contracts and isolated engine tests. Report affected customers, devices, sessions, business applications, predicted new allows/blocks, uncertain cases and least-privilege exceptions. Test normal and failover paths. Show when historical evidence cannot evaluate a change. Never represent predicted outcomes as live proof. Block promotion on unaccounted critical impact.

Find duplicates, overlaps, conflicts, shadowing, stale aliases, redundant rules, expired exceptions, retired assets, unnecessary forwards, unowned exposure, performance hotspots, false positives and inactive rules. Include before/after diffs, reason, owner, business justification, expiry, approvals and one-click rollback. Protect disaster recovery, rare maintenance and break-glass rules. Natural-language policy creation only produces reviewable drafts under the same constraints.

12  Deterministic authorization, release and rollback

Default to observation for new adaptive functions. Distinguish routine approved feed changes, generated policy changes and incident response. Support observe, recommend, manual approval and tightly bounded preauthorized response modes per tenant and zone. Existing explicit approved firewall rules remain in force. Routine trusted updates may advance within approved limits after testing. New AI-generated enforcement requires explicit operator approval of the exact revision. Preauthorized responses can execute only existing reviewed templates on independently corroborated signals. No model can grant approval.

Enforce the following state machine in backend code for UI, API, scheduler, CLI, import and integrations alike:
draft -> schema and source validation -> dependency/conflict checks -> native engine configuration test -> isolated positive and negative fixtures -> performance checks -> twin comparison -> monitor-only observation -> approval -> limited canary -> verified promotion -> continuous review -> expiration or retirement.
Any failure leads to quarantine or rollback. Test using benign fixtures and authorized defensive test corpora. Require meaningful sample sizes, clean traffic, acceptable false positives, packet loss, latency, queue, CPU and memory headroom. Missing evidence blocks automatic promotion. Specify measurable configurable thresholds before enabling promotion. Approval binds tenant, scope, diff, hashes, expiry and expected base revision. Reject replay, stale approvals and concurrent conflicting changes. Revalidate after evidence changes. For urgent incidents use preapproved short-lived mitigations while permanent proposals proceed through review.

Apply atomic engine transactions where supported. Use durable staging, ordered activation, health checks and compensating rollback across engines. Journal and reconcile interrupted operations at startup. Never assume a cross-engine atomic transaction. Maintain immutable signed versions and an independent last-known-good recovery path. Probe management from the authorized management network and verify critical allowed and prohibited paths. Use a local commit-confirm watchdog for connectivity-affecting changes, with a configurable initial 120-second lab deadline. Roll back without needing the initiating browser. Pause automation after repeated failures. Provide separate emergency controls to freeze automation, revoke active automated leases and revert a specific change without disabling baseline filtering.

Bound automated actions by tenant, affected asset count, zone, duration, frequency, cumulative scope and renewal count. Start with alert-only. Require operator-configured caps before enabling automation. Prefer single-flow or service restrictions over host containment. Record owner, incident, evidence, expiry, verification, exception and release. Enforce expiry locally even during controller outage, reboot or clock disruption. Prevent silent renewal loops. Protect management, HA, backup, identity, DNS, DHCP, NTP, emergency, medical and other designated critical paths from automatic disruption. Shared NAT, CDN or uncertain asset identity requires review. Require separate approval for endpoint isolation.

Forbid AI or unattended adaptive logic from opening ports, broadening access, creating unrestricted allows, disabling universal safeguards, deleting audit history, weakening validation, changing identities/permissions, changing its own budgets, bypassing review, modifying management, permanently blocking networks or signing/deploying its own proposals. Require step-up authentication and configurable two-person approval for high-impact human changes. Log denials and attempted bypasses.

13  Scheduling and cost controls

Implement durable, resumable, idempotent schedules with per-source rate limits, jitter, backoff, single-flight locking, priority, tenant fairness, maintenance windows and audit. Use event-driven urgent local updates. Suggested tunable schedule:
- Continuous packet enforcement, flow collection and local reputation matching.
- Every minute local anomaly evaluation. Every five minutes risk recalculation.
- Every 15 minutes inventory reconciliation and eligible intelligence deltas. Respect publication cadence, quotas and license limits. Fetch daily EPSS when published.
- Hourly eligible Suricata updates and service health reconciliation. Watch critical health continuously.
- Every six hours optional AI review of selected anomalous summaries.
- Daily rule relevance, false positives, new gaps and posture deltas.
- Weekly unused policy review, catalog reconciliation and full security posture report.
- Monthly full policy, access, expiry and exception audit.
- Immediate reevaluation on asset, patch, exposure, feed, policy or sensor changes.
Use hashes and change detection to skip unchanged inputs. No LLM requests for ordinary sync or per-event analysis. Batch, cache safely by tenant and version, cap cost/tokens/calls per interval and provide an all-AI-off test including actual outbound-call counts.

14  Fleet, HA and incident coordination

Provide active/passive HA with supported virtual IP failover and state synchronization. Authenticate and isolate sync traffic. Version policies, leases and config, prevent concurrent writers, handle split-brain with fencing, validate standby readiness, sequence rolling updates and test failback. Document which NAT, VPN, WAF and inspected sessions reset. No claim of seamless failover without measurements.

Use Agit8or Connect with tenant-scoped, authenticated, revocable pairing, signed requests, least privilege, expiry, idempotency, replay protection, bounded retries, offline queues, loop prevention and conflict handling. Integrations are optional. Verify actual contracts before enabling each adapter. Use contract tests for unavailable peers and label them accordingly. No changes to other repos without authorization.
- ClientSt0r: assets, ownership, business criticality, consolidated tickets and remediation status.
- rem0te: endpoint software, patches, health and separately approved isolation/release.
- OPNMGR: multi-site oversight and explicitly authorized expiring external firewall actions. Preserve separate pfSense and OPNsense validation.
- ExploitHound: import authorized findings and evidence with freshness and confidence.
- MailThreatZero: validated campaign indicators and historical DNS correlation.
- m0nitor: availability, performance, health and rollback signals.
Demonstrate a synthetic email indicator, historical match, endpoint identification, consolidated ticket, scoped temporary response, monitoring, expiry and ticket update. Avoid duplicate enforcement across products. Include syslog, structured webhooks, SIEM export, configurable notifications and optional privacy-reviewed, opt-in anonymized intelligence sharing. Prevent cross-tenant raw data sharing. Keep optional deception services isolated, internally scoped, disabled by default and unable to initiate unrestricted egress.

15  Operator experience and governance

Use existing design language, accessible light/dark responsive UI, keyboard support and clear mobile views. Provide a first-run wizard, per-site and MSP overview, topology, interfaces, VPN, WAN/QoS, state browser, traffic explorer, rule editor, simulation, signatures, AI proposal inbox, CVE explorer, asset timeline, incident queue, policy hygiene, updates, backups, HA, audit and recovery pages. Use real backend data. Make empty, stale, partial, learning, degraded and unsupported states explicit. No decorative fake metrics.

Show searchable catalog totals, affected assets, reachable KEVs, vulnerable services, coverage, unresolved risks, active and dormant rules by reason, measured optimization, anomalies, temporary restrictions, prevented changes, costs, sensor drops, feed age and deployed versions. Drill down CVE -> affected version -> asset -> exposed path -> effective rule -> test evidence -> observed outcome -> remediation. Provide reverse lookup from any block including why now, expiration and safe appeal. Distinguish patched, validated mitigation active, detection only, partial mitigation, exposed/unprotected, not applicable and unknown. Keep patch status independent from mitigation. Never close a vulnerability solely because a virtual patch exists.

Provide owner, administrator, analyst, approver, auditor and read-only roles with scoped permissions, MFA, session controls, API credential rotation and tamper-evident audit export. Include configuration drift detection, compliance evidence mappings without unsupported certification claims, scheduled reports and safe CSV/JSON/PDF exports. Privacy defaults: metadata first, raw capture off, explicit bounded consent for any capture, encryption, access audit, retention and deletion by data class and tenant. Include sanitized local support bundles with preview. Extend sizing wizard using measured throughput, active flows, rule mix, WAN count, TLS workload, events per second, bytes per event, retention, replication and reload headroom. Give estimates and tested ranges separately.

16  Test matrix, documentation and final handoff

Automate unit, property, migration, integration, browser, API permission, tenant isolation, concurrency, deterministic rendering, signed update, load and end-to-end isolated VM tests. Keep privileged tests in disposable runners. Test model unavailable, malicious instructions in input, malformed proposals, conflicting reviewers, unexpected cloud calls, budget exhaustion, feed poisoning, partial sync, revoked signatures, incompatible packages, stale asset identities, backported fixes, expired leases, duplicate jobs, crash between apply steps, disk full, DNS loss, clock change, power loss, HA partition, rollback after migration and controller outage.

Mandatory scenario suite:
1. Prove unchanged Gateway-only behavior and no host firewall takeover after upgrade.
2. Demonstrate Linksys absent, present, uncertain, patched, shared dependencies, outbound and mixed-tenant cases.
3. Show one covered CVE, one detection-only, one invisible network path and one endpoint-only remediation with honest evidence.
4. Compare scheduled backup with anomalous upload. A score alone cannot trigger a block. A reviewed policy with corroboration permits one scoped expiring response.
5. Simulate an outbound UDP restriction affecting voice, Teams and remote support. Preserve approved dependencies and show uncertain cases.
6. Reject an unsafe AI draft, keep a valid proposal in shadow mode, approve its exact revision, detect a failed canary and restore the prior configuration.
7. Discover earlier synthetic activity after a revised advisory and report missing historical telemetry.
8. Disable every model and external connector, disconnect WAN and verify local enforcement, recovery and offline updates.
9. Boot, install, remove ISO, reboot, update, interrupt update, restore old slot and restore backup to a clean VM. Verify no default credentials, no WAN management and no cross-tenant exposure.
10. Test management lockout rollback, protected deny rules after failover, session handling and absence of unexpected fail-open paths.

Benchmark routing alone, stateful firewall, IDS, IPS, WAF/TLS and combined loads independently. Measure packet sizes, packets/sec, concurrent connections, new connections/sec, throughput, p50/p95/p99 latency, loss, CPU, RAM, disk, event backlog, reload peaks and recovery times. Include small packets and mixed workloads. Report hardware, drivers, virtualization, engine versions, rules, dataset and confidence. Publish no unmeasured speed, cost, reduction or security claims.

Provide operator and developer guides, architecture and data-flow diagrams, trust model, compatibility matrix, ISO build and verification instructions, Proxmox and physical installation guide, safe migration from current gateway and read-only external firewall config import with unsupported items flagged, backup/restore, offline operation, recovery runbooks, upgrade/downgrade limitations, feed licensing, privacy, tuning and troubleshooting. Update inventory, changelog, release checks, installer chain and roadmap through existing project tooling.

At each handoff report actual files changed, commands run, passing/failing/skipped tests, evidence paths, build artifact paths and hashes if produced, limitations, risks and next milestone. Distinguish source written, image built, boot tested, install tested, pilot approved and production qualified. If a builder lacks virtualization, signing credentials or hardware, finish all independent work, provide reproducible test jobs and mark the corresponding gate pending. Never fake a successful build or substitute an archive for an ISO.
