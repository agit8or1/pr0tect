# Changelog

## Build 44 development candidate — 2027-01-02

- Boot-time XFRM module loading uses the fixed packaged dependency closure with bounded decompression and a private temporary file; module lockdown and firewall defaults remain unchanged.
- Verify real XFRM link creation and removal before declaring the capability. Four local dependency-loader regression tests passed; [installed candidate qualification](https://github.com/agit8or1/pr0tect/actions/runs/53297613670) is pending. Build 43 remains the primary verified development ISO, and IPsec is not yet qualified.

## Unreleased — appliance source after Build 42 candidate

- Validate the enrolled OpenVPN certificate and local key pair using OpenSSL public-key comparison and certificate expiry preflight before starting VPN processes or creating tunnel interfaces. Reject missing, symlinked, malformed or mismatched credentials with a generic operator recovery message. Add real ephemeral key-pair tests and an isolated expiry-failure/no-mutation regression. Existing dependencies only; three bounded local OpenSSL commands per OpenVPN apply. [39 hosted source regressions passed](https://github.com/agit8or1/pr0tect/actions/runs/53236917357), including both added tests; installed interoperability pending; no existing enrolled credential or update trust changed. Not included in Build 42.

- Bound IKE credential reads to 65 bytes, reject links and non-regular files before parsing, and reject incorrect length/encoding without exposing values. Isolated local valid/invalid input checks and all 37 hosted source tests passed ([run 53230680866](https://github.com/agit8or1/pr0tect/actions/runs/53230680866)); an initial directory-descriptor test failure was corrected by checking the descriptor type before reading. Installed-image qualification pending. No change to enrolled keys or update trust. Source-only, not included in Build 42.

- Require both configured IKE identities in one authenticated parent SA before reporting installed IPsec child status; reject missing or duplicate identity lines. Eight isolated parser fixtures and the 35-test hosted source regression passed; installed interoperability remains outstanding. Credential preflight and bounded daemon readiness passed the previous 34-test source CI. Source-only, not in Build 42.

- Stage enrolled IKE key replacements privately on the same filesystem, flush the new file before atomic replacement, and preserve the old key on staging or replacement failure. Add synthetic permission, cleanup and failure tests. Source-only; hosted regression pending. No power-loss durability claim or change to existing installations.

- Harden private IPsec configuration staging and add cleanup/permission regression tests. Source-only; not packaged in Build 42. Hosted regression and exact-image qualification required before claiming a verified runtime change.

## Unreleased — OS planning

- Prioritize the dashboard, flow diagnosis and safe configuration changes. Add RC1 usability checks and extend the standalone OS backlog. Documentation only.

## Build 36 source • awaiting signing enrollment

- Require a pinned lab authority, create a paired signed .p0u from installer slot readback and check it before distribution. Add a separate development channel alongside stable GitHub retrieval. No owner-signed build has been issued.

## Build 35 development • RC1 held

- Added WireGuard, OpenVPN and IPsec wizard shortcuts on VPN. View engine configuration, WireGuard handshakes, transfer totals and saved peers. Generate split-tunnel client settings without handling client private keys. The text export is a template. OpenVPN and IPsec still support fixed peers only.
- A signed upgrade from 33 remains blocked until the matching offline signer is available. Preserve existing installations and backups.

## Build 34 development • RC1 held

- Show management-only throughput from real interface counters and flag password-only administrators. Add management shortcuts and threat intelligence search synonyms. Trial boots temporarily reopen private HTTPS for web confirmation, with no WAN trial listener.
- Run all seven dashboard suites in the existing CI entry point. See [eleven-phase release requirements](os/RC1-SCOPE.md). The lab ISO passed UEFI installation and HTTPS smoke testing.

- Check a fixed GitHub channel on demand alongside existing local uploads. Stable channel contents require a qualified signed release. Use private HTTPS to confirm a system trial. Existing MFA owners authenticate locally first. Failure to confirm triggers rollback.

## Build 27 expanded offline development draft — 2026-12-30

- 450,215,936-byte standalone installer; expanded dependency-closed driver and firmware inventory, 768 MiB boot and fixed 512 MiB persistent data partitions.
- 121,396 NVD 2026 records and 1,882 CISA KEV entries, authenticated offline lookups, reviewed DNS suffix block policy, opt-in Suricata protocol event groups, persistent bounded incidents, more diagnostic tools and packaged IPsec binaries (IPsec management not yet enabled).
- Actual BIOS and OVMF optical installation with on-disk readback; WAN DHCP unavailable/recovery, LAN DHCP complete lease exchange, static WAN/LAN, authenticated HTTPS, persistent configuration, TCP DNS and matching UDP NXDOMAIN wire responses verified. Default QEMU CPU fails Suricata; modern CPU tested.
- Native GitHub draft ISO attachment uploaded and downloaded again with matching SHA-256. Updated dashboard screenshots use controlled lab telemetry. No public default change or RC1; new lab signing key and clean-install requirement. See os/appliance/EXPANDED-27.md for evidence and remaining gates.

## Build 25 lab development — 2026-12-30

- Dual BIOS/UEFI optical boot and installed disk boot with the same local-console default.
- Faster read-only blank-disk scanner with progress, explicit default-No consent and full write verification.
- Sequential console options and stable per-adapter IDs, exact MAC/name selection, existing policy retention on same-role address edits.
- LAN-only fail-closed fallback for unavailable primary DHCP in basic configurations; retry WAN DHCP without reinstalling or changing the LAN setup.
- Overview distinguishes missing DHCP lease from a real IPv4 address.

## Build 21 lab development — 2026-12-30

- Local console is the default for installer and installed-disk boot; serial is explicit.
- Branded four-stage installer, default No disk confirmation and readback verification.
- Grouped CLI, interface MAC selection, DHCP/static WAN and static LAN, optional LAN DHCP, prefix/dotted-mask validation, trial/rollback and persistent configuration.
- Guest-agent read-only QEMU discovery through the named private VirtIO channel.
- Revised first-run wizard, network overview, device/neighbor inventory, filterable packet log, interface action and dark/light management styling.
- Retested final packaged DHCP WAN, static WAN, saved IPs, QGA ping/inventory, blocked guest-exec and private HTTPS. See appliance evidence and open RC1 gates.


This log tracks changes to the project.

## Pre-RC1 source development (not yet in Build 19 ISO)

- Added a four-step initial setup guide and a live physical adapter cabling checklist; existing preview and timed trial still control configuration writes.
- Added searchable DHCP lease and IPv4 neighbor observations, with source filtering and clear presence/identity limitations.
- Added structured recent firewall log rows with rule index, action, ingress/egress, protocol and endpoints; filter and order by event and inspect raw text. No persistent firewall logging claim.
- Corrected download links to the HTTPS GitHub Pages downloader and documented the UEFI-only boot requirement.

## pr0tect OS Build 19 · Development checkpoint

- Added dedicated Interfaces navigation, live physical NIC addresses, speed, duplex, MTU and error/drop counters; moved VLAN configuration to the Interfaces page.
- Packaged the redesigned dashboard, named operators, mandatory TOTP for new users, configurable management limits and local alerts into the lab ISO.
- Added checksummed browser and command-line downloads and an optional same-key Build 20 upgrade exercise. The new lab key is incompatible with earlier images.
- Refreshed nine UI screenshots and added the [RC1 readiness checklist](os/RC1.md). This is not a release candidate.

## Changes from the previous source development cycle

- Validate WAN DHCP lease duration and host addresses. A missing or malformed lease now shows as lost without interrupting the dashboard. The monitor rejects invalid renewals.
- Keep offline preview rules enabled when shared inventory is uncertain. Validate dependency references even for dormant rules.
- Included in the Build 19 source snapshot; historical Build 17 media are retained.

## pr0tect OS 17 · Isolated lab build

- Added the [appliance](os/README.md), installer and signed A/B upgrade path, console and management dashboard.
- Added routing, multi-WAN, firewall and NAT policy, DHCP, DNS, Suricata inspection and offline configuration review for pfSense and OPNsense.
- See [validation and known limitations](os/appliance/EVIDENCE.md). The Gateway release and installer pins remain unchanged.

## v0.1.0-beta.32 · Main release

- Search all known exploited vulnerabilities by CVSS network vector and review rule assignments. See [evidence](docs/BETA32.md).

## v0.1.0-beta.31 · Main release

- Preview eligible OWASP rules and managed templates before routing traffic. See [evidence](docs/BETA31.md).

## v0.1.0-beta.30 · Main release

- Count distinct feed CVEs with eligible traffic checks by mode. Search routes by CVE and review matches by engine. See [evidence](docs/BETA30.md).

## v0.1.0-beta.29 · Main release

- Show traffic inspection by route. Drill into virtual patch matches and blocks on the dashboard. See [evidence](docs/BETA29.md).

## v0.1.0-beta.28 · Main release

- See total signatures under Gateway health, split by engine and policy mode.
- Add four optional signed virtual patches. Reject AI changes to fixed methods. See [evidence and upgrade notes](docs/BETA28.md).

## v0.1.0-beta.27 · Main release

- Show distinct affected CVEs without active checks and the known exploited subset. Filter service findings by the next action.
- See [screenshots and verification](docs/BETA27.md).

## v0.1.0-beta.26 · Main release

- Compare eligible OWASP rules across configured services before approving a signature update, policy change or rollback.
- Require a new review if a service is replaced during approval. See [signed upgrade evidence](docs/BETA26.md).

## v0.1.0-beta.25 · Main release

- Count each matched OWASP detection once per request and separate blocking evaluations from threat trends and repeated-source alerts.
- Inspect blocking evaluations and raw rule IDs through the grouping menu. See [screenshots and verification](docs/BETA25.md).

## v0.1.0-beta.24 · Main release

- See configured HTTP checks beside each HTTPS service.
- Open **HTTP scan rules** to inspect matched OWASP IDs by service and time range. Blocking evaluations have a separate label.
- See [screenshots and verification](docs/BETA24.md).

## v0.1.0-beta.23 · Main release

- Keep platform administrators inside the gateway menu when they open Customers. Give restricted accounts navigation for assigned organizations.
- Show the total number of configured HTTP scan rules beside Requests. Open the count to see the OWASP, custom rule and virtual patch breakdown.
- See [screenshots and verification](docs/BETA23.md).

## v0.1.0-beta.22 · Main release

- Show the number of distinct attack rules within running service policies. Separate blocking and monitoring assignments and count CVEs on bound patches.
- Display zero findings for an empty inventory and preserve feed and worker availability indicators.
- Replace the repository overview mockups with [captured gateway screens](docs/BETA22.md).

- Establish shared engineering and security review standards, independent audit cadences and private finding management.
- Restore the standalone update page when the managed signature interface is absent.
- Install the distribution ModSecurity engine and CRS before running the Linux gateway tests.
- Pin workflow actions and Linux CI dependency hashes. Add scheduled Python dependency audits, CycloneDX reports and static checks.

## v0.1.0-beta.21 · Main release

- Inspect a service’s rule IDs by configured paranoia level and separate unknown levels and explicit removals.
- Limit per-service rule matches to the selected instance and CRS release. Omit paused and inactive routes from worker assignments.
- See [service coverage, isolated traffic results and recovery](docs/BETA21.md).

## v0.1.0-beta.20 · Main release

- Reduce the sidebar from 35 destinations to 12. Open related tools above each page and search across sections with Ctrl+K.
- Search synchronized service findings locally and prepare constrained route checks with independent model review, isolated controls and human approval.
- See [navigation, model testing and upgrade notes](docs/BETA20.md).

## v0.1.0-beta.19 · Main release

- Track CISA catalog additions, updates and removals. Correlate GitHub-reviewed package advisories with service and SBOM inventory.
- Search coverage by service, product, vendor, rule source, path and CVE. See pending, monitoring, partial, unknown and missing dedicated checks.
- Run the signed pack or a single proposal in an isolated engine. Record fixture outcomes and timing. Keep lab actions separate from deployment.
- Add opt-in HTTPS peer reputation filtering, protect the Threat Intelligence provider key on disk, and reject unapproved feed destinations.
- Back up before schema version 2. See [upgrade and recovery](docs/BETA19.md).

## v0.1.0-beta.18 · Main release

- Display attack-tagged rules as a subset of loaded OWASP conditional rules. Keep all loaded IDs and the malware database separate.
- Show running HTTPS services with ready workers, virtual patches by source and mode, upload scanner assignments and distinct attack rule matches in retained traffic.
- Exclude stopped services, maintenance, changed bindings and suspended patches from applicable counts. No policy or database changes are required.

## v0.1.0-beta.17 · Main release

- Install a local ClamAV runtime from pinned Ubuntu packages through Upload protection. FreshClam checks every six hours. A replacement worker verifies and compiles the databases before activation.
- Monitor or block request bodies and multipart form parts on assigned HTTPS services. Keep scanning decisions and coverage separate from CRS detections.
- Show loaded malware signatures on the dashboard, report stale databases and search Traffic log by verdict.

See [setup, measurements and rollback](docs/BETA17.md).

## v0.1.0-beta.16 · Main release

- Add a second signed template pack for three vendor-documented CVE mitigations. Search by CVE, service product and path.
- Group up to eight exact HTTP paths into one service-bound proposal and reject conflicts across the entire group.
- Test against the selected worker configuration, detect worker replacement and check rule and policy fingerprints before promotion.

See [review and rollback instructions](docs/BETA16.md).

## v0.1.0-beta.15 · Main release

- Check, verify, review and approve signed OWASP releases from the dashboard, loaded attack signature details or Software updates.
- Discover stable releases on schedule without changing a manual LTS selection. Confirm worker versions and report dashboard coverage after approval.
- Remove installation event panels from Software updates and the lab version view. Preserve audit storage and rollback.

## v0.1.0-beta.14 · Main release

- Add a guided service route preview, origin test and editable review. Search across settings and threat pages.
- Connect and test two OpenAI models from one key. Keep schedules optional and preserve paid usage when switching to local models.
- Preview signed OWASP updates and compare loaded detection IDs. Exclude configuration directives from dashboard attack counts.

See [operator instructions and test evidence](docs/BETA14.md).

## v0.1.0-beta.13 · Main release

- Prioritize service findings, applicable KEVs, unresolved versions and partial restrictions separately from global feed changes.
- Match supported numeric Maven ranges, preserve imported components during edits and correlate CVE aliases with KEV, NVD and EPSS records.
- Validate applicable signed mitigations in isolation. Allow service owners with platform access to opt into pending proposals. Keep retired templates suppressed for the same service binding.

## v0.1.0-beta.12 · Main release

- Show live progress, source counts, elapsed time, last failures and scheduled retries without refreshing the page.
- Queue missing publication date imports on upgrade. Discard incomplete NVD archives after failed downloads.
- Highlight signature counts and recent CVEs without explicit mappings. Build a service-specific exact-path check from a synchronized advisory, test in isolation and require manual review.

## v0.1.0-beta.11 · Main release

- Set up scheduled public feed checks in Threat Intelligence. Review new CVEs and KEV additions without explicit rule mappings.
- Test saved AI connections, inspect usage and estimated costs, and schedule suggestions separately from manual requests. AI proposals require human approval.
- Follow upgrade and rollback steps from download through gateway and WAF testing to restart. Progress polling is read-only and does not prolong the sign-in session.
- Support reduced motion and announce status changes to screen readers.

## v0.1.0-beta.10 · Main release

- Promote the tenant gateway, shared frontends, private RD Gateway pairs, backend pools and threat intelligence from the development previews.
- Publish every beta and release on main. Existing beta.9 installations use their browser updater.
- Back up the full guest before the role migration. See the [release notes](BETA.md) for recovery and test limits.

## v0.1.0-beta.10.dev.4 · Development branch

- Select development for installed beta development previews. Continue using main for releases.
- Check immutable manifests and ancestry on the selected branch, including the limited offline fallback.
- Add read-only channel regression checks and document the one-time test VM transition.

## v0.1.0-beta.10.dev.3 · Development branch

- Add a restricted portal, customer policies, versioned SQLite state, role assignments and customer-specific event views.
- Add private TCP hostname and source dispatch, health-based primary and least-connection pools, affinity and draining.
- Add endpoint worksheets, map filters, draft storage, service presets and measured isolated gateway checks.
- Review [deployment and downgrade precautions](docs/TENANT_GATEWAY.md) before using an isolated guest. The main release remains unchanged.

## v0.1.0-beta.10.dev.1 · Local development

- Add tenant network contexts, shared HTTPS routing, private RD Gateway pairs and health-aware round robin and weighted pools to the managed gateway.
- Add a local threat index, scheduled feed jobs, service inventory correlation, a signed development pack and guarded monitoring and approval.
- Stage the [development build](docs/DEVELOPMENT_GATEWAY.md) locally. Upstream CRS 4.25.2 LTS failed native validation on this VM. Keep the previous working ruleset.

## v0.1.0-beta.9

- Open Protection → Routing map to trace services or draft an HTTPS route without contacting an origin. Each service still has its own listener port.
- Explore loaded rule IDs, attack categories and named CVEs on the dashboard. Filter by service and review exceptions and higher paranoia levels.
- [Screenshots and validation](docs/GATEWAY_ACCEPTANCE.md)

## v0.1.0-beta.8

- Restore the WAF startup check used when staging an update from older builds. If the beta.7 candidate test failed, check GitHub again and review beta.8.
- Exercise the previous updater against the packaged candidate in an isolated folder.

## v0.1.0-beta.7

- Add worker inventory checks, signed CRS previews, policy controls and optional response inspection.
- Report gateway traffic and review findings. [Test results and limitations](docs/GATEWAY_ACCEPTANCE.md)
- Show which branch supplies gateway updates.

## v0.1.0-beta.6

- Increase the default idle timeout to 60 minutes. Keep saved limits and offer two and four hours.
- Count active editing and navigation toward the idle timer. Enforce the eight-hour sign-in limit.
- Wrap administration actions on small screens.

## v0.1.0-beta.5

- Reduce dashboard font sizes, headings and counters.
- Show distinct CVE references, linked rule counts, PHP and Node.js injection, SQL injection and XSS. Search installed rules and filter by attack category.
- Keep existing inspection policies and rules unchanged.

## v0.1.0-beta.4

- Update [h2](https://github.com/advisories/GHSA-6hr6-w5qg-qmwg) to 4.4.1 and [hpack](https://github.com/advisories/GHSA-8v8h-hg4w-mvq2) to 4.2.0.
- Pin cffi, pycparser and typing-extensions for replacement Python environments. Existing installations retain the previous build for rollback.

## v0.1.0-beta.3

- Keep the version at the bottom of the gateway menu across desktop, compact and mobile widths. Select it to open Software updates.
- Display progress, a timestamp and explicit results for GitHub checks. Review and install remain separate actions.

## v0.1.0-beta.2

- Consolidated gateway and web lab development on `main`. New managed builds check that branch for updates.
- Added RCE and signature inventory, local blocking rules, AI reviews, webhook alerts, administrator invitations, session controls and live TLS certificate replacement. See [Settings](docs/SETTINGS.md).
- Added version history and startup fallback for subsequent systemd updates. Preserved the separate web wizard rehearsal, transfer checks and capacity records.

## v0.1.0-beta.1

- [Beta testing guide](BETA.md) for the pinned live gateway and its companion tools.
- Added client comparisons, listener transfer checks and an installed dependency inventory.
- Retain firewall recovery records after uncertain additions and isolate listener tests from live certificates.

## Earlier development

- Added disposable [VPN transport checks](docs/TRANSPORT.md#vpn-transport-scope) with no host forwarding, live account or device changes.
- Added a [remote access transport rehearsal](docs/TRANSPORT.md#rd-gateway-transport-rehearsal) with separate HTTPS and UDP results and an isolated Nextcloud compatibility fixture.
- Added [offline firewall previews](docs/FIREWALL_PREVIEW.md), [native application checks](docs/APPLICATION_LABS.md) and explicit WebDAV monitoring with transfer boundary tests.
- Added [standalone dashboard verification](scripts/test_standalone.py) and a [two-extension SIP lab](docs/TRANSPORT.md#sip-signaling).
- Verified [private service listeners](docs/TRANSPORT.md#private-service-listeners), [Clientst0r ticket updates](docs/CONNECT.md#native-psa-lab) and [Rem0te evidence](docs/REM0TE.md#native-state-verification) in isolated labs.
- Added a [native OpenSSH check](docs/SSH.md) with source and connection limits and per-session authentication outcomes.
- Added [Connect SDK pairing and Customer 360 plans](docs/CONNECT.md), [budgeted second opinions](docs/AI_REVIEW.md) and [protocol certificate checks](docs/TLS_LAB.md#protocol-handoff).
- Verified [monitor failover](docs/AVAILABILITY.md), [delegated site reviews](docs/CUSTOMERS.md#delegated-site-reviews), [m0nitor correlation](docs/NETWORK_REPORT.md) and [infrastructure protocols](docs/TRANSPORT.md#infrastructure-visibility-matrix). Added key identifiers to lab certificates.
- Added [Test mail](docs/MAIL.md), [signed identity checks](docs/IDENTITY_GATE.md) and [offline Rem0te evidence review](docs/REM0TE.md).
- Added [Test DNS](docs/DNS.md) in Services with a disposable resolver, policy checks and large reply verification over TCP.
- Added a [signed rollback rehearsal under load](docs/CAPACITY.md#rollback-during-traffic) to the readiness exercise. The isolated profiler now matches the slowest requests with inspection, upstream, event loop and prior audit timing.

- Added a [persistent container lab](docs/CONTAINER.md#persistent-monitor) with administrator sign-in, a private named volume, fixed loopback endpoints, verified restart and Docker health checks.

- Added [service dependency tracking](docs/SERVICE_WIZARD.md#service-dependencies), direct and indirect health context, circular link checks and a [test readiness report](docs/TEST_READINESS.md).

- Added [scheduled maintenance](docs/SERVICE_WIZARD.md#planned-maintenance) with one bounded UTC window per monitored service, early cancellation, automatic resumption and an administrator CLI. The isolated outage exercise now verifies a service that remains offline after maintenance.

- Added optional scheduling at wizard approval, a **Needs attention** filter, failure guidance, 14-day certificate warnings, recent pass counts and recovery timing. Export [service health](docs/SERVICE_WIZARD.md#review-service-health) through the dashboard or `health-report`.

- Added opt-in [automatic HTTPS checks](docs/SERVICE_WIZARD.md#automatic-health-checks) with failure and recovery history, dashboard controls, CLI status and a repeatable outage exercise.

- Added the [service wizard](docs/SERVICE_WIZARD.md) as P1-10, bringing the roadmap to 103 criteria and the web pilot to 66. A disposable dashboard can manage additional local monitors. The CLI saves an approved profile, policy and test record together after successful HTTPS checks.

- Added [TCP and UDP loopback listeners](docs/TRANSPORT.md) with peer restrictions, session caps and idle expiry. Added an [isolated container exercise](docs/CONTAINER.md) for the HTTPS monitor.
- Added [signed alert imports](docs/CONNECT.md) with per-service bindings, durable duplicate checks, local recovery records and revocation. Interactive pairing and live integrations remain open.
- Added [optional HTTPS recall checks](docs/OFFLINE.md#optional-https-recall-checks) and [independent review of anonymous reports](docs/HONEYPOT.md#independent-review-of-counts). A signed dispute prevents a positive review.

- Added [offline advisory verification and shared recalls](docs/OFFLINE.md) for F5-04 and F6-03. Administrators can pin a source, rotate signing keys and withdraw a snapshot across independent sites. A dependent trial suspends on its next check after receipt of a recall or expiry of its evidence.

- Added [per-customer exports and policy template previews](docs/CUSTOMERS.md) under F4-08 and F4-02. Administrators can review inherited settings and service overrides in ordered groups. Reports use authenticated control records and omit raw requests, operator notes and network addresses.

- Added two [web gateway criteria](docs/CUSTOM_RULES.md). P2-11 covers custom monitor rules, review and offline tracing. P2-12 covers bounded JSON validation. Both support the existing alert response controls. The project now tracks 102 criteria, including 65 in the web pilot.

- Added [emergency traffic controls](docs/TRAFFIC.md) to the loopback HTTPS lab. Administrators can stop one service, pause a source, route and method pair or matched rule, and opt into a one-time trigger. The worker pool shares decisions and restores confirmed pauses on restart.

- Verified [external HTTPS renewal and rollback](docs/TLS_LAB.md#external-renewal-and-rollback) across two Linux workers. A replacement worker can recover the current validated identity while a file update is incomplete. Certificate inventory checks now cover five service and usage examples across two workspaces.

- Added [two-worker acceptance](docs/GATEWAY.md#two-worker-acceptance) for gateway routing, protocols, rule decisions, limits and baseline reviews. Linux test discovery includes the inventory and gateway exercises.

- Added a [worker history filter and recovery timing](docs/WORKERS.md#recovery-history). A possible evidence gap prevents baseline approval. Recorded [inventory acceptance](docs/INVENTORY.md#linux-acceptance) and recovery after a single worker exited with 400 TLS connections open across the pool.

- Expanded the progress graphics, README and roadmap to cover every product track. The full project, web pilot and remaining tracks now have separate totals. Active features and blocked items are visible within their tracks.

- Added optional [multi-process gateway workers](docs/WORKERS.md) with connection balancing, certificate checks, rate limits shared across processes, one audit writer and bounded worker replacement. The sizing wizard compares the automatic worker count with the workload. Both progress graphics now show the F5-05 result outside the pilot score. [Shared-host measurements](docs/WORKERS.md#shared-host-measurements) cover up to 40 gateway workers across six CPUs.

- Added the [VM sizing wizard](docs/SIZING.md), offline planning, optional CPU and memory detection, JSON and print output. The progress report now tracks the wizard as P6-14. F5-05 separately tracks future multi-process verification on VMs with 40 or more vCPUs.

- Published [twelve short capacity runs](docs/CAPACITY.md) with 200 open TLS connections. The gateway returned 93,600 correct responses. Five of the six paired runs exceeded a latency limit.

- Added optional [sequential TLS sessions](docs/GATEWAY.md#sequential-sessions) for up to 200 loopback connections, a bounded audit writer and [a verifiable build inventory](docs/RELEASE_REVIEW.md). The initial 32 connections and one request per connection remain the defaults.

- Added [operations and release evidence](docs/OPERATIONS.md), encrypted configuration restore, incident timelines, scoped MSP test contracts, bounded alert retries and an opt-in plain upload budget. The capacity and independent release gates remain open.

- Added [scoped pilot trials](docs/TRIAL.md) with isolated rule review, delegated signing, separate operator approval, monitor windows, health checks, local rollback and patch follow-up. The regular gateway remains in monitor mode.

- Completed [Phase 3 validation](docs/ADVISORIES.md#phase-3-acceptance) with accelerated local refresh, independent publisher history, simulated mitigation outcomes and an inventory gap across three server types.

- Started P4 with a restricted [offline method comparison](docs/GATEWAY.md#method-replay). The dashboard displays projected decisions, missing evidence and missed or misclassified workflows. No imported rule can be deployed.

- Completed P3 implementation with [time-window reviews, preserved evidence, private HTML exports and listener coverage](docs/ADVISORIES.md#historical-evidence). The gateway stays in monitor mode.
- Limited Ubuntu server verification jobs to the distribution package archive so unrelated hosted-runner repositories cannot prevent server setup.

- Added [per-instance advisory evidence](docs/ADVISORIES.md#interpreting-the-review), semantic version boundaries, exact backport references, conflicts and a separate EPSS likelihood display.

- Kept certificate listing and offline reports available without optional TLS packages. Repeated imports retain the previous distinct fingerprint.

- Started P3 with [advisory imports and earlier activity](docs/ADVISORIES.md), hourly local file checks, last valid data on failure, withdrawal history, a service review and interactive evidence panels.

- Completed P2 implementation. [Eighteen compatibility checks](docs/GATEWAY.md#workflow-compatibility) passed on IIS 10.0, Apache 2.4.58 and Nginx 1.24.0. Pilot review remains open.

- Added a certificate expiry queue, public identity details, last verified HTTPS origin and tenant-wide inventory reports. Windows checkouts preserve the pinned JSON digest.

- Added [single-stream HTTP/2 termination and reviewed IPv4/IPv6 reputation imports](docs/GATEWAY.md). Valid requests retain the same monitor policy on both HTTP versions.

- Added [cross-protocol X.509 inventory and monitored PEM replacement](docs/TLS_LAB.md#certificate-inventory). F8 adds three later items, taking that total to 36. The first pilot remains 61 items.
- Added isolated real-server compatibility checks and automatic validation of the generated status pages.

- Added a local evidence timeline, separate private and community consent, and a [counts-only collector](docs/HONEYPOT.md#collector-boundary). Both reporting paths are off by default. A synthetic HTTPS round trip passed on loopback.

- Added [a passive honeypot, authenticated evidence exports and optional aggregate reporting](docs/HONEYPOT.md). P6-13 expands the pilot from 60 to 61 items. Existing IDs are unchanged. Sharing remains off by default.

- Added [service settings and rule review](docs/GATEWAY.md#policy-review) with a draft comparison, revision history, restoration and per-service workflow results.

- Added [six web workflow checks](docs/GATEWAY.md#workflow-compatibility) and per-phase development and validation bars to the public progress graphic.

- Added a [bounded gzip size check](docs/GATEWAY.md#scope-and-limits) to the monitor. Requests retain their original bytes. Events identify incomplete checks and transport limits.

- Verified package integrity and repeat startup in a disposable Linux test environment.

- Added a [browser dashboard](docs/GATEWAY.md#interactive-dashboard) with live loopback test traffic, request and rule details, search, light and dark themes, JSON reports and a standalone offline replay.

- Added [reviewed service baselines](docs/GATEWAY.md#review-an-application-baseline) and evidence checks for each replacement.

- Added optional [source, country, reputation and rate checks](docs/GATEWAY.md#source-and-rate-checks) to the monitor. The web-lab-2 digest covers eight rule IDs. Address and geographic inputs are fictional snapshots.

- Started P2 with a [monitor-only HTTPS gateway](docs/GATEWAY.md), pinned metadata rules, two API policies, bounded HTTP/1.1 forwarding and an end-to-end rehearsal. No production or web server compatibility claims.

- Completed the P1 implementation with the [private certificate lab](docs/TLS_LAB.md), live context rotation, automatic renewal and failure alerts. Independent lab acceptance and release approval are still open.

- Added named operators, authenticator codes for administrators, read-only viewers, approved snapshot imports, revisioned monitor policies and authenticated review results. Legacy workspaces require re-enrollment.

- Added the [Linux inventory CLI](docs/INVENTORY.md), private per-tenant SQLite storage, revision checks, listener and build review, and a self-contained HTML report. The offline demo uses fictional services. No traffic handling or policy enforcement is enabled.
- Added [inventory tests](scripts/test_inventory.py) and recorded the first P1 evidence. Lab testing and release review are pending.

On December 13, 2026, the project published its initial design and pilot scope.

- Added [three interface mockups](docs/MOCKUPS.md) with fictional data to illustrate the proposed workflow.
- Defined the [web pilot and later protocol tracks](ROADMAP.md) with acceptance criteria.
- Documented [rule validation and recovery](docs/ARCHITECTURE.md), [service coverage](FEATURES.md) and [security reporting](SECURITY.md).
- Expanded the pilot from 44 to 60 items and later work from 29 to 33. Kept all existing IDs. Added IIS to the pilot and versioned application profiles to F7.
- Added [historical exposure analysis, policy simulation, coverage checks, emergency lockdown and incident review](FEATURES.md). Defined five optional AI roles.
- Moved tenant isolation, publisher key recovery and integration contract tests into the pilot. Added certificate automation, application baselines, drift monitoring and isolated backup verification.
- Published an [IIS walkthrough and proposed performance targets](docs/PILOT.md) and added [CrowdSec](COMPARISON.md#crowdsec) to the comparison.
- Added a [policy comparison](docs/PILOT.md#policy-comparison) for historical matching and policy comparison on fictional events.
- Separated pilot approval from production use in the [progress reports](docs/DEVELOPMENT_STATUS.md). Summary schema version 2 has four values per row. No gateway implementation credit was added.

[Back to pr0tect](README.md)
