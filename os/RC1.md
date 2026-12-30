# RC1 readiness and implementation backlog

**Status: pre-RC1 development.** Build 25 is an isolated dual-firmware lab checkpoint, not a release candidate. The scope below is the requested full feature plan, with an explicit gate for each workstream. Continue in dependency order. Do not claim a control as implemented until its tests and evidence pass.

| Workstream | Existing implementation | Next work and acceptance gate |
| --- | --- | --- |
| Interfaces and onboarding | Dedicated Interfaces page, physical adapter inventory, WAN/LAN assignment, primary DHCP WAN, VLANs, management console, backup WANs | Guided setup, cabling checklist, console DHCP/static tested in Build 21; expand to role assignment and preview; arbitrary OPT interfaces, VLAN parent selection, live virtual interface inventory, DHCP/static, PPPoE, IPv6 including prefix delegation; bonding, bridges, MTU and virtual IPs with management lockout regression |
| Firewall, NAT, logs | Ordered IPv4 zone rules, aliases, schedules, forwards, counters, raw recent logs | Build 21 packages a filterable structured view of up to 50 recent logged packets with rule number; add persistent per-rule identity, state table and safe state controls, policy diagnostics, floating rules and NAT variants, IPv6 parity; independent allowed/denied flow tests |
| Recovery | Encrypted network configuration exports, staged trial and rollback, A/B update and cold standby | Scheduled local/off-device backups, encrypted versioned full recovery including identity with explicit restoration policy, storage quotas, restore wizard, power-loss and rollback tests |
| Security and system releases | Signed update bundles, console authorization, lab trust key, read-only source evidence | Dedicated protected release keys, authenticated manifest/discovery, reproducibility, update compatibility and recovery, signed artifact SBOM and provenance, pin rollover policy, Secure Boot, hardware support and full independent review |
| Monitoring & alerts | WAN charts, bounded incidents, acknowledgment, users/settings, local sound | Continuous sampling without dashboard sessions, persistent bounded event/audit store, severity, deduplication, escalation, SMTP and authenticated webhook notifications with bounded retries, private destinations and egress controls; event survives reboot and notification delivery test |
| LAN service management | DHCP pool, reservations, leases, DNS forwarding/local override, relay and observed neighbors | Per-VLAN pools, lease persistence and safe revocation, Build 21 packages a filterable read-only lease and neighbor inventory (not proof of identity or presence); add device name and last seen, DNS resolver/cache controls, allow/block lists, controlled DNSSEC, block telemetry, verified feed refresh with rollback |
| VPN | WireGuard with peer configuration | Peer wizard, status and scoped key lifecycle, site-to-site policies, export with secret-safe handling, tunnel health and deny tests; IPsec and OpenVPN evaluation before broad support claim |
| Diagnostics | routes, nftables policy, counters, neighbor inventory, memory, monitoring | Constrained ping, traceroute, DNS lookup, interface errors, capture with role/size/duration bounds; route and gateway tests, support bundle redaction, no shell interpolation or open scanning |
| Threat intelligence / selective AI | CVE database tooling, reviewed template projection, passive local IDS and limited timed block | Signed curated inventory and feed freshness, selective Suricata loading, virtual patch review/preview, anomaly detection, safe rollback, no autonomous unapproved blocking; test benign baseline, false positives, stale/hostile data |
| Traffic control | Weighted and policy-based routing | Per-interface/zone/application shaping, priority queues, QoS and schedules; fairness, saturation and latency evidence |
| HA | Manually fenced cold standby | Authenticated config synchronization, state replication, VIPs, quorum/fencing, split-brain and failback, backup/restore across versions |
| Fleet | Standalone local UI | OPNMGR integration using authenticated private enrollment, scoped RBAC, signed bounded configuration actions, telemetry/alerts into ClientSt0r, offline queue and idempotent recovery; never add a separate customer portal |
| UI and UX | Desktop/mobile-responsive dark/light management | First-run guided workflow; interface detail, actionable alert center, network map grounded in observed links, dashboard customization, accessible keyboard/focus, consistent mobile layout; capture real UI with synthetic data and exercise each action |

## Appliance storage and full feature packaging

The development image is intentionally small and RAM-rooted; it is not full production media. RC1 should include a durable data partition with controlled growth, explicit system/slot recovery, persistent configuration, log retention and inspection/signature storage, an update manager with space and signature checks, hardware/firmware coverage and an explicit artifact feature inventory. Keep large CVE and threat feed data separately managed, versioned and authenticated; do not inflate the ISO with unused signatures solely to increase its size. Validate offline installation, storage exhaustion/recovery, upgrade compatibility and resource sizing with actual VMs and physical devices.

## Exit gates

- [ ] Feature acceptance tests and safe migration from supported prior versions.
- [ ] Threat model, privacy and egress checks; no unresolved high/critical defects or secrets.
- [ ] Complete, fresh, artifact-specific OS and dependency inventory; distribution and advisory review; document local DHCP patches and mixed-package provenance.
- [ ] Cold boots, clean install, authenticated upgrades, A/B rollback and disaster recovery on supported hardware and isolated VMs. Build 25 adds legacy BIOS and UEFI optical installer and installed-disk boot paths. Full upgrade, rollback, and physical hardware qualification remain open.
- [ ] Long-duration multi-NIC, real ISP failover, IPv6, network load, traffic shaping and storage/integrity qualification.
- [ ] Independent security review, authorized production signing and artifact-specific binary provenance.
- [ ] Download, verify and upgrade instructions, support and recovery procedures, all screenshot and feature claims truthful.
- [ ] Maintainer sign-off before publishing an actual RC1 label. No deployment to customer gateways is authorized by this checklist.

Build 25 retains the Build 21 lab key distinct from Build 19/20 and earlier. Fresh installation is required for BIOS boot; do not force a trust-key replacement. The private lab signing key is not distributed. See [evidence](appliance/EVIDENCE.md), [engineering policy](../docs/ENGINEERING.md) and [MSZ-SDS](../SECURITY-ASSURANCE.md).
