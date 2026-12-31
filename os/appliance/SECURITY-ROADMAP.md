# Release readiness and full firewall scope

The release remains a lab candidate until boot/install, actual packet paths, recovery,
upgrade/rollback, and operator usability pass. A bundled binary or screen does not
count as a supported feature. Report engine, configuration, runtime, packet-flow
and integration evidence separately. Do not enable new enforcement silently.

## P0 — management and onboarding

- Tested local and serial installer on legacy BIOS and UEFI, clear progress and
  disk selection, explicit destructive confirmation, disk boot independent of ISO;
  real target install/readback, physical hardware and varied hypervisor tests.
- Hardware inventory including unknown PCI controllers, binding/drivers, link,
  MAC, speed and addresses; usable DHCP/static selection for WAN/LAN and VLAN.
- Separate private management profile: optional on-link gateway and explicitly
  allowed remote private/CGNAT admin prefixes, no default route or forwarding.
- Temporary WAN recovery: console-authorized, one observed administrator IPv4,
  maximum 60 minutes, no persisted listener, WAN DHCP for unconfigured NIC;
  active WAN supported. Network-changing operations are intentionally restricted
  in recovery until safe transaction/rollback coverage exists.
- Authenticated persistent password, TLS certificate identity, optional MFA and
  operator roles; test timeout/logout/lockout/reboot, connection errors and recovery.
- Restore advanced dedicated management NIC and VLAN configuration, and support
  routed admin policy for configured LANs. Never silently expose management to WAN.
- Network connectivity diagnostic: real NIC/link/ARP/route/listener state; show
  client scope, gateway, TLS fingerprint and specific remediation.

## P1 — stateful firewall and secure routing
- Stateful conntrack (SPI), explicit ingress/egress direction, anti-spoofing
  and policy rule order, default deny, logging, IPv4/IPv6 parity, packet tests;
  NAT/PAT, port forward policy, aliases, schedules, DMZ, VLAN, multi-WAN failover,
  dynamic DNS, PPPoE, virtual IPs, DHCPv4/v6, SLAAC, secure DNS, DHCP reservations,
  route tables and policy routing, bandwidth/traffic shaping (QoS).
- WAN ingress/egress IP/CIDR blocklists and allowlist exceptions, log-only then
  enforce with rule attribution and counters. IPv6 parity, atomic updates,
  conflict detection, allowlist precedence and signed feed provenance.
- GeoIP/ASN policy, reputation and threat feeds, botnet/C2/Tor/anonymizer
  categories, updating source provenance/license, freshness and rollback;
  geography is probabilistic, not identity or a substitute for firewall rules.
- DNSBL, domain and category/content filtering with policy groups,
  SafeSearch, encrypted DNS policy, exceptions and statistics. Application ID
  and optional explicitly authorized TLS inspection, own CA lifecycle, pinned
  apps/banking/health exclusions, no silent interception.
- Suricata IDS and tested inline IPS, CVE-aware virtual patches/asset relevance,
  rule and feed lifecycle, alert context, log-only simulation, false-positive
  suppression, rollback and optional AI recommendations (no required cloud AI).
- DoS/rate controls, state limits, inbound/outbound spoof/bogon policies,
  port scans, lateral segmentation, optional WAF/reverse-proxy rules and
  malware URL blocking. No claims of protection without packet-path coverage.

## P1 — VPN
- WireGuard: existing engine and initial peer implementation, complete
  remote-access and site-to-site profiles, key and peer lifecycle, tunnel
  routing/ACL, keepalives, client export/QR and handshake/traffic health.
- OpenVPN: package verified engine/dependencies and supervised config; TLS
  remote access and site-to-site, CA/cert lifetimes, CRL, MFA where supported,
  split/full tunnel, export, DNS, HA, routing and access policies.
- IPsec/IKEv2: strongSwan engine bundled; full connection supervisor and
  policy UI not yet implemented. Certificate and PSK site-to-site,
  road-warrior EAP/certificate, secure proposal defaults, NAT-T, DPD/rekey,
  route-based and policy-based tunnels, interoperability tests.
- Optional managed mesh integrations (NetBird, Tailscale) without mandatory
  external dependency; optional SSTP and L2TP/IPsec only where justified,
  disabled by default. No PPTP. GRE is tunneling, not encryption.
- Test real bidirectional encrypted traffic, rekey, failover, revocation,
  multiple clients, route collisions, DNS leaks, IPv4/IPv6 and packet loss.

## P2 — operation, lifecycle and enterprise
- Responsive dashboard with live telemetry, rule hits, bandwidth, interface
  health, actual VPN tunnel status, IDS alerts, top talkers, DNS/category
  metrics and system health; no simulated production metrics.
- Alerting by syslog, email, webhook and MSP Connect/OPNMGR integration,
  flow exports, structured audit trail, searchable logs and retention.
- Transactional changes and automatic rollback, signed A/B updates,
  configuration export/restore, encrypted secret backup, least privilege,
  MFA/RBAC, hardening, HA config synchronization and fenced failover.
- Offline self-contained ISO, SBOM and license notices, reproducible and
  verified downloads, vulnerability checks and signed release artifacts,
  minimum hardware requirements, bare metal and VM acceptance.
