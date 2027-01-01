# Operator redesign — RC1 acceptance register

All items remain open until verified on the candidate. Record commit, test, evidence, limitations and disposition for each. Use partial, implemented awaiting verification, verified, blocked or unsupported. Preserve existing functionality, server authorization, recovery and update trust. Never use production systems for testing.

Build 38 development increment [eab3485](https://github.com/agit8or1/pr0tect/commit/eab348506b1eee5b346b455c575811d52c73cb7a): implemented compact protection/feed snapshot panels, actionable network/incident queue, live telemetry, Network/Security/Activity/NOC dashboard views, browser-local favorites and recent destinations, persistent collapsible sidebar, mobile shortcuts, and pane-aware navigation. Security view uses the existing appliance state: configured and observed protections, VPN engine state, offline and workstation feed metadata, recent rate-limited reputation events. NOC changes presentation only and retains session/trial safeguards. Widget visibility/order and theme are browser-local (not shared per operator); drag/resize, time-series persistence, complete feed enforcement and other register items remain open. JavaScript syntax and unique HTML IDs checked; 27 local backend/collector regressions passed. Separately, all 27 console, real PTY keyboard and installer-presentation tests passed against the candidate commit's repository sources and local disposable fixtures (`python -m unittest -q test_console test_terminal test_installer_presentation`). Build 37 default VGA optical installation passed both firmware modes, with complete BIOS keyboard flow passed and UEFI menu recognition incomplete. [Build 38 ISO build qualification](https://github.com/agit8or1/pr0tect/actions/runs/53092963876) passed source/browser suites and exact-image BIOS/UEFI installations with installed Chromium and mobile controls. [Exact Build 38 evidence](BUILD-38.md) records successful independent readback, network, traffic, VGA, disk safety, invalid signature rejection and metadata report role/persistence tests on both firmware modes. Build 38 is the primary development download; no compatible signed update is claimed. All requirements remain individually open until their full acceptance criteria pass.

First increment ce39245c splits 10 workspaces into 32 task views. Run CHROMIUM=/path/to/chromium python os/appliance/test_task_views.py with Playwright. Offline smoke only. Also test authenticated roles, browser history after sign-out, expired sessions, actual settings persistence and the installed image.

- [ ] 01 Compare common workflows in FortiOS, UniFi, OPNsense, pfSense, PAN-OS, Sophos, WatchGuard and RouterOS. Create original UI.
- [ ] 02 Inventory every route, control, field, wizard, RPC, service, console, update and recovery path. Map old to new with working links, permissions, dependencies and tests.
- [ ] 03 Responsive shell, compact rail, pinned and recent destinations, breadcrumbs, history, search, alerts, pending changes and contextual help. Keep build metadata secondary.
- [ ] 04 Canonical Dashboard, Network, Firewall, Security, Threat Intelligence, VPN, Devices, Monitoring, Logs & Reports, Diagnostics, System and Help workspaces. Group by task. Avoid duplicate editors and misleading controls.
- [ ] 05 Shared light/dark tokens, compact and comfortable density, accessible semantic status, neutral panels, readable tables and consistent icons.
- [ ] 06 Dashboard prioritizes actionable alarms, WAN, protections, threats, VPN and health. Add traffic and security timelines, consumers, blocked destinations, events, interfaces, gateways, tunnels, feeds, services and resource drilldowns. Per-user responsive layout, resize, presets, time ranges, refresh and reset. Distinguish stale and missing telemetry.
- [ ] 07 Distinguish single-NIC management, setup, routed, bridge where supported, recovery, network and firmware trials. One actionable checklist per mode. Preserve management-only functionality.
- [ ] 08 Resumable guided/advanced setup from hardware and migration through identity, time, NIC assignment, WAN/LAN, VLANs, DHCP/DNS, protections, MFA, validation, apply, verification, recovery and backup.
- [ ] 09 Interface inventory, driver/link/error counters, VLANs, bridges, LAGG, DHCP relay, DNS, IPv6, multi-WAN routing, topology and dependency checks.
- [ ] 10 Management listener and source restrictions, active path and lockout preview, certificates, sessions, audit and revocable single-source WAN recovery limited to one hour. Never automatically expose management.
- [ ] 11 Policy editor with order, bulk actions, metadata, dependencies, hits, effective matching, shadows, unused rules, plain-language summaries and guided creation.
- [ ] 12 NAT types, port-forward wizard, exposure preview, associated rules and conflict checks.
- [ ] 13 Typed reusable objects, aliases, schedules, groups, import/export, validation and reverse references. Inline creation must retain edits.
- [ ] 14 Security overview shows effective enforcement, interfaces, updates, exceptions and events. Cover DNS/web filtering, application control, virtual patching and reviewable AI recommendations.
- [ ] 15 Suricata IDS/IPS profiles, interface activation, signatures, exceptions, updates, drops, validation, rollback and controlled traffic evidence.
- [ ] 16 Feed provider, license, category, provenance, schedules, health, changes, deduplication, expiry, last-known-good data, exceptions and enforcement lookup. Distinguish collector reports from installed and enforced lists.
- [ ] 17 GeoIP database lifecycle, country/region/direction policies, observe mode, exceptions, impact and hit history.
- [ ] 18 VPN workspace for servers, tunnels, clients, status, peers, logs, routing and diagnostics.
- [ ] 19 WireGuard remote and site wizards, peer lifecycle, split/full tunnel, native profiles, official client links, secure enrollment and revocation.
- [ ] 20 OpenVPN and IPsec guided setup, certs, identity, auth, pools, DNS, policy, routing, native clients and live verification. Label fixed-peer limitations accurately.
- [ ] 21 Device inventory, confidence, leases, groups, sessions, events, history, reservations and reversible quarantine.
- [ ] 22 Filterable live sessions, interfaces, rates, translations and top talkers. Pause, bounded history, saved filters and exports.
- [ ] 23 Unified live and historical logs with event-to-policy, signature, feed, tunnel, device and audit links. Preserve filters on return.
- [ ] 24 Guided troubleshooting with evidence, local connectivity tools, capture, effective rule/NAT/route lookup and redacted support bundles.
- [ ] 25 Draft diff, stale revision protection, concurrent editing, impact, validation, atomic apply, verification and rollback. Separate firmware and network deadlines. Never expose secrets in diffs.
- [ ] 26 Signed GitHub and local updates, actionable errors, progress, reconnect, boot verification, rollback and compatibility. Never replace trust to bypass missing signer.
- [ ] 27 Encrypted backup, restore rehearsal, schedules, revisions and pfSense/OPNsense import mapping. Report exclusions and unsupported policies.
- [ ] 28 Server-enforced roles, MFA, recovery, account/session audit and last-admin safeguards.
- [ ] 29 Grouped alerts with cause, resolution, acknowledgement, maintenance and tested delivery integrations.
- [ ] 30 Permission-aware Ctrl+K object search, synonyms, task shortcuts and direct links.
- [ ] 31 Offline contextual examples, dependencies, risks, troubleshooting, recovery and updated console references.
- [ ] 32 Shared forms, inline errors, advanced disclosure, preserved inputs, unsaved navigation protection and consistent actions.
- [ ] 33 Distinct empty, denied, unsupported, loading, disabled, failed, stale and no-match states.
- [ ] 34 Installer BIOS/UEFI, VGA/serial, disk safety, hardware, Proxmox, guest agent, offline installation and real progress.
- [ ] 35 Console groups, reliable numbering, keyboard navigation, recovery, remove typed KEEP while retaining automatic safe rollback.
- [ ] 36 Modular local assets, bounded polling, cancellation, large data pagination and measured performance. Preserve focus and draft state.
- [ ] 37 WCAG 2.2 AA, keyboard, focus, labels, contrast, reduced motion, zoom, 1366/1440/1920/2560 widths, tablets and phones.
- [ ] 38 Validate access boundaries, session expiry, CSRF, CSP, encoding, secret redaction and offline operation. No external telemetry.
- [ ] 39 Exercise all 40 scenarios below with interactions, failures and resulting state recorded.
- [ ] 40 Unit, API, browser, visual, accessibility, performance, migration, roles, offline, console, install, upgrade, rollback and traffic tests. Review screenshots.
- [ ] 41 Execute phases in order: audit, shell, dashboard/setup, networking, policies, VPN, security, monitoring, administration, installer/console, qualification.
- [ ] 42 Close only with evidence. Record actual blockers and unsupported capabilities. Hold RC1.
- [ ] 43 Verify actual development ISO, checksum, independent readback, trusted update where available, notes, matrix, screenshots, upgrade and recovery instructions. No main or appliance changes.

## Source-only inventory progress — January 1, 2027 UTC

[Rendered inventory and navigation run 53114163574](https://github.com/agit8or1/pr0tect/actions/runs/53114163574) passed: 19 pages, 32 named panes, no duplicate IDs, offline desktop/mobile navigation and draft-preservation smoke. The inventory reported six static controls without label metadata. [Source change ed121cc](https://github.com/agit8or1/pr0tect/commit/ed121cc885bedbc5c99617b61162443f23cb52cc) supplies initial names for three dynamic action buttons and visible labels for encrypted backup, reviewed template and signed local update file inputs. [Regression 457fe94](https://github.com/agit8or1/pr0tect/commit/457fe94037a38ee818a71eb3c101d71cdc608dd6) makes missing static label metadata a test failure. [Appliance source regression 53120247179](https://github.com/agit8or1/pr0tect/actions/runs/53120247179) passed; [new rendered inventory 53120247114](https://github.com/agit8or1/pr0tect/actions/runs/53120247114) passed; actual job logs record 19 pages, 32 named panes, no duplicate IDs, zero static controls needing label review and successful offline navigation smoke. [Inventory artifact](https://github.com/agit8or1/pr0tect/actions/runs/53120247114/artifacts/18393737449). These are post-Build-38 source changes, not included in the immutable ISO. Dynamic controls, actual accessible names, screen-reader interactions, roles, RPCs, and real installed workflow acceptance remain open. No RC1 requirement is closed on this evidence.

[VPN wizard source change 5bcb839](https://github.com/agit8or1/pr0tect/commit/5bcb8391fafb7004e23ad91eac33bb8bf3978471) requires a private admin session without network or firmware trial and rejects duplicate WireGuard draft public keys and tunnel addresses before review. [Appliance source regression 53126544965](https://github.com/agit8or1/pr0tect/actions/runs/53126544965) passed. [Offline mobile wizard regression 53126573736](https://github.com/agit8or1/pr0tect/actions/runs/53126573736) passed January 1, 2027 UTC; actual job 164513411201 logs confirm role and trial gating, duplicate public key/address rejection, cancellation, 19 pages and 32 panes with no duplicate IDs and offline navigation smoke. No installed/live VPN or complete redesign qualification is inferred. These source changes require a subsequent distinct image version; Build 38 remains immutable.

[Client profile source change 55e2f26](https://github.com/agit8or1/pr0tect/commit/55e2f266efc68f5995ca1d71519af1e95fcce0cc) separates read-only WireGuard client settings input from the firewall configuration draft and invalidates generated output on role, trial, saved VPN configuration or state-refresh failure. [Mobile regression 8c41e6d](https://github.com/agit8or1/pr0tect/commit/8c41e6d15093c2b42e10b2be76ec8b5fd065189c) adds validation of actual downloaded text, draft preservation and stale export rejection using synthetic offline data. [Hosted Chromium run 53133004231](https://github.com/agit8or1/pr0tect/actions/runs/53133004231) passed January 1, 2027 UTC; job 164533521374 logs explicitly confirm the validated downloaded text, preserved draft, stale role/trial and refresh-failure rejection. [Source regression 53133004203](https://github.com/agit8or1/pr0tect/actions/runs/53133004203) passed all 17 tests. No runtime changes are claimed for the immutable Build 38 image, and live VPN interoperability remains open.

## Scenario coverage

1–10 Install, management-only, add second NIC, DHCP WAN, static WAN, VLAN, isolated guest, DHCP/DNS, rule, inline alias.
11–20 Port forward, failover, WireGuard, add/revoke peer, OpenVPN, IPsec site tunnel, disconnected tunnel, IDS monitoring, prevention, feed setup.
21–30 Block investigation, narrow exception, GeoIP, top consumer, firewall event, policy attribution, restricted admin, MFA, binding change, failed network recovery.
31–40 Encrypted restore, pfSense import, OPNsense import, GitHub discovery, verified update, boot confirmation, failed update recovery, failed feed, email/webhook, report export.

## Additional regression requirements

Test deep links and browser Back across roles, session expiry during review, interrupted reconnect, two simultaneous drafts, stale telemetry during outage, low disk and clock skew. Preserve filter context and keyboard focus. Measure navigation time and steps against the previous image. Never store credentials in URLs or view preferences.
