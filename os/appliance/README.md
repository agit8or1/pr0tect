# pr0tect OS · Isolated lab development

## Management HTTPS compatibility (Build 40)

The management listener supports TLS 1.3 and modern TLS 1.2 with ephemeral ECDHE and AES-GCM. TLS 1.0, TLS 1.1 and TLS 1.2 CBC suites are rejected. Windows 10's Schannel does not support TLS 1.3, so older TLS-1.3-only builds can fail before the sign-in page with `SEC_E_ILLEGAL_MESSAGE`. Use the complete `https://<management-address>:8443/` URL displayed by console option 3 and verify the certificate fingerprint before entering credentials. A successful TCP test only establishes port reachability; TLS and sign-in must also succeed. The console prints up to three handshake failure reasons per session without recording client addresses or payloads. On modern clients, a reset can also indicate an intermediary or listener issue; the Windows 10 explanation does not establish the cause for Windows 11. Build 40 includes this change. Existing installed images are unchanged; WAN access rules, certificate validation and update signature checks remain intact. Actual Windows client qualification remains open.

### Routed management response timeout — development correction

A Windows 10 target client completed TLS 1.2 and received HTTP 200 headers, but the login body timed out. A small HTTP 404 response arrived in full; IPv4 DF probes succeeded at 1,400 bytes and reported fragmentation at 1,500 bytes. This establishes a reduced path MTU and is consistent with a management-path PMTU blackhole, not a failed TLS negotiation. The exact dropping hop is not established.

Build 41 limits the dedicated Linux IPv4 management listener's TCP MSS to 1,200 bytes before listen, permits only conntrack-related ICMP fragmentation-needed feedback matching an authorized TCP 8443 management flow, and retains existing management source scope, authentication, TLS, forwarding and update trust. This is not a global interface MTU change. [Routed namespace regression](https://github.com/agit8or1/pr0tect/actions/runs/53181824565) initial run failed on test-only nftables syntax; [corrected routed regression](https://github.com/agit8or1/pr0tect/actions/runs/53182010056) passed all 26 tests and verified both recovery mechanisms. [Build 41](BUILD-41.md) passed both installed firmware paths and the reduced-MTU routed test. Actual Windows desktop evidence remains required. Build 40 is unchanged. If diagnosing an existing deployment, use a small unauthenticated HTTPS request and DF pings from the client, or test on the same management LAN; never enter credentials while certificate verification is bypassed.

## Latest standard-qualified development ISO — Build 43

**[Download pr0tect-os-43.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/pr0tect-os-43.iso)** · [SHA256SUMS-43](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/SHA256SUMS-43) · [Permanent prerelease](https://github.com/agit8or1/pr0tect/releases/tag/os-build-43) · [Download index](../downloads/README.md)

Size: 1,113,653,248 bytes. SHA-256: `161622c2ae34308a09f2d2fc00515b07ca3efb94b240fc09c6bb69609fbec157`. Exact source: [42df949](https://github.com/agit8or1/pr0tect/commit/42df94928d876ea822def7c9a490974253f99e47). All eight standard exact-image workflows passed. [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) · [Successful publication](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Permanent public development prerelease, published and asset digests verified [January 2, 2027 UTC](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). Original authenticated [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18441448657) and [checksum](https://github.com/agit8or1/pr0tect/actions/runs/53237479615/artifacts/18440963941) artifacts remain fallback until April 2, 2027 UTC. Unsigned installer for isolated blank lab disks only; no compatible signed update.

[Exact source and test evidence](BUILD-43.md). Both BIOS and non-Secure-Boot UEFI passed installation, disk readback, authenticated TLS 1.2/1.3, desktop/mobile Chromium, routed HTTPS, dual-NIC lifecycle, firewall/NAT/blacklist, VGA, signature rejection, report lifecycle and disk safety. Build 43 includes VPN credential preflight hardening and local OpenVPN enrollment. [Routed missing-credential rollback](https://github.com/agit8or1/pr0tect/actions/runs/53255246927) passed on both firmware paths with independent deny/allow receipts. [Isolated WireGuard authenticated traffic, default deny, explicit allow and revocation](https://github.com/agit8or1/pr0tect/actions/runs/53267188977) passed on both firmware paths. [Isolated fixed-peer OpenVPN authenticated traffic, default deny, explicit allow and replacement-certificate rejection](https://github.com/agit8or1/pr0tect/actions/runs/53279422267) passed on both firmware paths. Authenticated OpenVPN peer status, IPsec authenticated tunnels, broader client interoperability and native Windows 10/11 desktop evidence remain open.

## Build 42 — previous qualified development ISO

**[Download pr0tect-os-42.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-42/pr0tect-os-42.iso)** · [SHA256SUMS-42](https://github.com/agit8or1/pr0tect/releases/download/os-build-42/SHA256SUMS-42) · [Permanent prerelease](https://github.com/agit8or1/pr0tect/releases/tag/os-build-42)

Size: 1,113,653,248 bytes. SHA-256: `f7b1dd01b98340193a0a1066c7725b3230ff3c94f06ef49a9bb58929b096c4db`. All eight exact-image workflows passed. [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53203302389) · [Publication](https://github.com/agit8or1/pr0tect/actions/runs/53204195657). Unsigned installer for isolated blank lab disks only. Do not reinstall to recover signing.

[Exact source and test evidence](BUILD-42.md). Both BIOS and non-Secure-Boot UEFI passed actual installation, disk readback, authenticated TLS 1.2/1.3, obsolete/CBC-only rejection, desktop/mobile Chromium and routed HTTPS over a 1,400-byte path with upstream PMTU feedback suppressed. Dual-NIC, firewall/NAT/blacklist, default VGA, invalid signature, report lifecycle and disk safety passed separately. Native Windows 10/11 desktop evidence remains open.

## Build 40 — previous qualified development ISO (NOT RC1)

**[Download pr0tect-os-40.iso](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411891732)** · [SHA256SUMS-40](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411448564) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53164997682)

Size: 1,039,859,712 bytes (991.7 MiB). SHA-256: `4d736bf839c5bb17592a3c12162095e1f4b1259f396868eab1832a48c75c87d9`. GitHub sign-in required; artifacts expire April 1, 2027 UTC. All eight exact-image qualification workflows passed. [Permanent publication](https://github.com/agit8or1/pr0tect/actions/runs/53174363745) failed at GitHub release creation (HTTP 403); no permission or signing bypass attempted. At the time of Build 40, Build 38 was the permanent public fallback. Unsigned development installer for **isolated disposable blank lab disks only**. No compatible signed .p0u; preserve existing installations. Not RC1 or production.

[Exact source and test evidence](BUILD-40.md). Both BIOS and non-Secure-Boot UEFI passed installation, real TLS 1.2 and 1.3 HTTPS, rejection of legacy/CBC-only negotiation, desktop/mobile Chromium, dual-NIC DHCP/static rollback and cold boot, actual default-deny/NAT/blacklist traffic, VGA keyboard navigation, invalid update signature rejection, report authorization/persistence, and eight disk-safety cases. Windows 10/11 native-client testing remains an open RC1 gate. No appliance or main branch change.

## Build 38 — previous permanent public development prerelease (NOT RC1)

**[Download pr0tect-os-38.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/pr0tect-os-38.iso)** (922,943,488 bytes; 880.2 MiB) · [SHA256SUMS-38](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/SHA256SUMS-38) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53101485393)

SHA-256: `aef172fc453cf57f6dde7934d569380051bf0a902248e22968a8bbd944ff016d`. Permanent GitHub development prerelease assets; the original Actions artifacts expire April 1, 2027 UTC. Unsigned development installer, **fresh disposable blank lab disk only**. No compatible signed .p0u; do not overwrite existing installations. Not RC1 or the stable release.

[Exact source and test evidence](BUILD-38.md). Both BIOS and non-Secure-Boot UEFI passed optical install, disk readback, authenticated HTTPS and installed desktop/mobile browser checks, default VGA keyboard flow and clean shutdown, dual-NIC DHCP/static rollback and cold boot, actual IPv4 NAT/default-deny/reputation packet receipts, invalid update signature rejection with unchanged slots, private intelligence report persistence and viewer denial, and all eight serial installer cancellation/nonblank disk safety cases. [Final VGA qualification](https://github.com/agit8or1/pr0tect/actions/runs/53107734689). The independently downloaded image matches the pinned [source 0d8c46d](https://github.com/agit8or1/pr0tect/commit/0d8c46d5a04f92911ec3c2af81713966461eacaa) and inherited trust. This is derived media, not a clean full-source rebuild. Appliance-managed feed synchronization, live GeoIP/IPS, full VPN interoperability, operator redesign and remaining RC1 gates are open. [Actual installed browser screenshots](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384510823).

**Archived Build 37:** [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230) · [Evidence](BUILD-37.md).

**Archived Build 36:** [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18365023247) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18364918623) · [Evidence](BUILD-36.md).

![Installed Build 37 Threat intelligence](../../docs/images/os/intelligence-37.png)

## Build 32 — historical isolated lab candidate (NOT RC1)

- [Actual raw Build 32 ISO](https://github.com/agit8or1/pr0tect/actions/runs/53009278334/artifacts/18348541327) · 455,663,616 bytes (434.6 MiB) · GitHub sign-in required; temporary Actions retention, not a permanent release.
- [Verified checksum archive](https://github.com/agit8or1/pr0tect/actions/runs/53009278334/artifacts/18347968373) · SHA-256 `24a0f639590f5ac8e66426b597fdde01c22db94844547162cae8e56a528b4dd0`.
- [Screenshots from the installed Build 32 VM](https://github.com/agit8or1/pr0tect/actions/runs/53009278334/artifacts/18348356891): dedicated sign-in screen, overview and detected interfaces.
- [Build 32 verification and limitations](BUILD-32.md) · [RC1 readiness](../RC1.md).

Build 32 combines the revised login, dashboard and help/tooltips with retained WireGuard, OpenVPN and IKEv2 wizards. Single-NIC setup allows private management using the enrolled password (or local-MFA-gated token); an on-link gateway enables automatic private/VPN source scope without a public default route. Public sources remain blocked. Use the local console to transition to routing when the automatic source ranges overlap proposed connected networks. Two NICs are required for routing. BIOS and non-Secure-Boot OVMF install/boot and real HTTPS sign-in were verified. Keep production installation on hold: no secure-boot/physical hardware, signed production upgrade, full interop/load, IPv6/HA or independent security qualification.

The older build sections below are historical. This candidate is **not** the main public release; no production release or main download has been changed.

## Build 27 expanded offline media (under verification)

This development ISO contains a 768 MiB A/B boot volume and a 512 MiB ext4 data volume, broad wired Ethernet/storage/virtualization driver support, firmware, diagnostics, opt-in Suricata protocol event rules, DNS suffix blocking, the existing WireGuard engine, and packaged but inactive IPsec tooling. It includes the 2026 NVD annual database and historical CISA KEV catalog; the web Security page supports exact CVE lookup without internet access. Threat data is reference-only; existing service alerts and temporary approved block logic remain limited and no autonomous exploit verdict is enabled.

Use an isolated modern x86-64 VM with 3 GiB RAM (the tested TCG CPU model is `max`; default qemu64 fails Suricata with an illegal instruction. In Proxmox, test CPU type host on compatible hardware; other CPU models are not qualified), at least 2 GiB blank disk (8 GiB recommended), two NICs, and SeaBIOS or OVMF without Secure Boot. The fixed-size data volume does not yet expand into the remaining disk. Build 27 has a new lab key and requires a fresh installation. Do not apply Build 27 as an update to older media. Production signing, full historical CVE coverage, signed independent feed updates, active IPsec, inline IPS, IPv6, physical hardware compatibility, full traffic logging, growth and rollback coverage are not complete.

The prepare-expanded.py helper retrieves exact reviewed package pins and the NVD/KEV snapshot. If an upstream feed changes, it stops rather than silently building a different snapshot. The additional packages are listed in expanded-packages.lock.json; snapshot counts and digests are in threat-snapshot-27.json. Run the helper with a new nonexistent destination, supply it to build.sh via EXPANDED_INPUTS, and retain the pinned base packages, compiler and local patched DHCP binaries. Use a distinct lab signing key; never commit private keys.

## Build 25 installation and interface management

Start with the [Build 25 ISO download](../downloads/README.md). Use a new blank lab disk; Build 25 shares the Build 21 lab update key, but BIOS boot requires a fresh installer because updates do not change the bootloader. Earlier Build 19/20 images use different keys. Keep a powered-off backup of any existing installation. The image is unsigned, local state is plaintext, and independent release qualification remains outstanding.

Open **Interfaces** from the navigation rail or **Manage interfaces** on Overview. Each physical Ethernet adapter reports its actual IPv4 address(es), link state, driver-reported speed and duplex, MTU, RX/TX errors and drops when available. Unsupported metrics remain blank. Assign WAN and LAN, configure primary static or DHCP WAN, and configure tagged networks on the LAN trunk here. Backup WANs and static routes remain in **Gateways & routes**, WireGuard in **VPN**, and management-port setup still requires the console. Do not confuse inventory with uncommitted draft values. All changes go through preview, the same supervisor validation and timed confirmation/rollback. Arbitrary optional routed physical networks, bonding, PPPoE and IPv6 are not implemented yet.

See [RC1 readiness](../RC1.md). The following Build 17 field-test notes remain relevant to earlier images and the shared networking functionality.

## Build 17 field test

Use an isolated test VLAN or a separate lab switch behind an existing firewall. Keep the previous gateway powered and physically separate. This image uses a development signing key, unsigned UEFI media and unencrypted local state. Do not use production secrets or hand it a public uplink. Treat the new DHCP builds as local fixes pending independent review. A physical deployment has not been validated.

### Inspect an existing firewall before installation

Open pr0tect-17-Migration-Review.html locally in a trusted modern browser on a secure workstation. The report has the same XML parser as the appliance. It sends no requests. It cannot check hardware identity, validate kernel rules or prove policy equivalence. Clear the report and close the tab after use. A backup can contain passwords and private keys. Do not upload it to a public converter or include it in a ticket.

- In pfSense, use Diagnostics → Backup & Restore. Choose the full configuration as XML. See the [Netgate backup guide](https://docs.netgate.com/pfsense/en/latest/backup/configuration.html).
- In OPNsense, use System → Configuration → Backups. See the [OPNsense backup guide](https://docs.opnsense.org/manual/backups.html).
- Choose a plain, unencrypted UTF-8 XML working copy without statistics, maximum 8 MiB. Keep any original encrypted recovery export separate. Use encrypted local storage for the working copy. Remove it according to your data handling policy after the migration.
- Run the report on a copy first. Record the source version, original interface roles and switch VLANs. Verify every warning against the source firewall. The report shows network details. Keep it private.

### Import to a draft

1. Install Build 17 or upgrade the lab gateway. Back up the current pr0tect configuration and take a disk snapshot. Start a fresh administrator session on an unused private interface. Resolve or discard any existing trial or draft.
2. Open Import and select the XML. The browser parses the file locally. It does not send the original XML to the gateway. Only translated network settings go to the supervisor for validation. System users, VPN keys, passwords and certificates are outside the translation schema.
3. Map WAN and LAN by physical MAC and cabling. Use a unique port for every optional static WAN. Check prefix lengths, gateway addresses and VLAN IDs. An ambiguous static WAN gateway needs manual entry. Dynamic WAN uses DHCP discovery on trial.
4. Compare the candidate settings and omissions. Static routes, outbound rules, inbound mappings and LAN DHCP each require a separate opt-in. Unchecked items are excluded. A port forward creates an independent inbound allow. Verify its source CIDR and destination before enabling it. Never enable competing DHCP servers.
5. Acknowledge the review and select Validate and load draft. The gateway validates schema, addresses, interface identity and nftables syntax. The imported draft replaces the entire network policy at commit. It does not merge previous rules. Recreate omitted settings, including management restrictions and inspection rules, before testing.
6. Review the generated policy, select Apply and check both allowed and denied traffic from test clients. Confirm only if the expected paths work. Roll back manually or let the 120-second trial expire. A client may retain an old DHCP lease. Renew its lease before retesting.

### Translation scope

| Category | Included | Check manually |
|---|---|---|
| Interfaces | Static LAN, primary static or DHCP WAN, up to three selected static backup WANs and directly attached LAN VLANs | PPPoE, bridges, LAGG, virtual IPs, DHCP secondary WAN, HA and unrelated trunks |
| Routing | Named IPv4 gateway references, matching static routes, explicit automatic outbound masquerade | Route priorities, failover groups, policy routing and hybrid or manual NAT |
| Firewall | Ordered legacy IPv4 LAN and VLAN outbound rules, TCP, UDP, ICMP and any, log flag, IPv4 and numeric port aliases, short port ranges | Floating rules, reject behavior, schedules, redirects, negation, inter-zone policy, IPv6, new model filter sections, feeds and dynamic aliases |
| Inbound | Selected single TCP or UDP primary WAN address mappings to LAN | Associated filter semantics, reflection, ranges, virtual addresses, secondary WAN and exceptions |
| Services | IPv4 system DNS, legacy Unbound host overrides, basic LAN pool, MAC reservations and lease duration | Kea, Dnsmasq, custom options, DNSSEC, split DNS, DHCP relay and hostname overrides |
| Other | No secrets or packages transferred | VPNs, users, certificates, IDS, plugins, web filtering and independent administrative controls |

Untranslatable active legacy filter conditions cause the importer to withhold the filter set. Disabled and IPv6-only rules are skipped. A reject becomes a silent drop. Any source on an internal interface is restricted to the corresponding subnet. Local outbound rules apply toward WAN. Unsupported sections can be absent from the report. A warning-free import does not establish equivalence. Compare every source rule with the generated policy. Existing private aliases, SIP/RTP exceptions, VPN routes, DNS permissions and egress restrictions deserve a separate review.

### DHCP handling

Build 17 compiles BusyBox from authenticated Debian source with a local check for the declared IPv4 length before header subtraction. The change addresses the code path reported in [CVE-2026-88833](https://security-tracker.debian.org/tracker/CVE-2026-88833). Debian still lists the original package as vulnerable. This is a local source modification. Several unused networking applets, including udhcpc6, httpd and wget, are excluded.

The WAN client and LAN server use separate non-root identities with bind-service and raw-socket capabilities. The relay retains bind-service only. The DHCP processes cannot acquire additional privileges through exec. A separate monitor takes the WAN link down on lease expiry, change or loss. Reapply after a lease change. The relay broadcasts to the originating VLAN for clients without an address instead of writing kernel ARP entries. Verify client compatibility and renewal on the actual network. A boot into Build 15 restores the old DHCP code.

### Pilot acceptance

Keep the trial disconnected from customer traffic until all applicable checks pass. Stop on any unexpected allow, incorrect interface assignment, service failure, management exposure or rollback failure.

- Verify SHA-256 out of band, confirm the test disk by serial, disconnect unrelated storage, attach a local console and use supported firmware. Check every physical port against its label and MAC. Verify at least two cold boots.
- On disposable peers test LAN and VLAN scope isolation, reservations, boot-time discovery, renewal, expiry, WAN address change, local DNS, blocked private responses and absence of management from WAN. Exercise malformed input only in an authorized isolated test environment.
- Compare source and candidate policy using known business flows and denied cases. Test outbound private ranges, inter-VLAN access, remote support, voice traffic, WAN NAT and VPN access. No port should become reachable solely because a rule was omitted.
- Remove each uplink, simulate upstream loss with carrier up, restore both, then check path symmetry on each mapping. Verify throughput, latency, packet loss, CPU, memory, event storage and watchdog behavior under representative load for 24–72 hours.
- Exercise configuration rollback, slot fallback, encrypted restore and recovery from a disconnected standby. Keep the original disk snapshot until acceptance. Preserve local console access during all cutovers.

## Pick one installation path

- Fresh VM or dedicated test machine — use pr0tect-os-17.iso. Verify the file against pr0tect-os-17-SHA256SUMS.txt from a trusted channel. The ISO is unsigned. The checksums detect corruption but do not authenticate the publisher.
- Existing compatible lab installation — take a powered-off snapshot or disk backup. Upload pr0tect-17.p0u from the existing update page. Use the same test signing authority. Do not reinstall. A mismatched trust key requires a separately signed package or a clean installation. The package replaces the kernel and initramfs, leaving the installed EFI loader, boot menu and installer unchanged.
- pr0tect-18.p0u is an optional same-feature test of the new update page. It increments the build number. It is not required to use build 17. Version checks reject same-version and older uploads.

## Build 15 changes and operating limits

Build 16 was reserved for update testing. Build 17 keeps the existing lab update key. Check both the package digest and the installed signing authority. Never install a lab trust key on a production firewall. The old version remains in the other slot after an upgrade. Booting that slot restores its old vulnerable software. Use an isolated lab for rollback and keep a separate powered-off backup.

### Inspection and vulnerability data

Suricata 8.0.9 replaces the 7.0.10 package. Unbound handles forwarding and local records. BusyBox udhcpd handles local leases. dhcp-helper relays requests for selected VLANs to one shared LAN server. Choose local DHCP or relay. Check older settings before upgrading because configurations with distinct relay destinations will fail validation. The installed Build 15 filesystem contains no dnsmasq executable.

The database lives on a trusted management host so the gateway can run from RAM with restricted egress. Use Python 3.12 and a separately managed installation of cryptography for Ed25519 verification. From os/appliance run the following on that host.

    umask 077
    python3 feed.py catalog.db
    python3 feed.py catalog.db --mirror /path/to/annual-feeds

Choose the first command for NVD HTTPS or the second for a prepared mirror containing YYYY.meta and YYYY.json.gz for 2002 through the current year. Schedule the chosen command on the management host and monitor its exit code. Each run checks annual revisions and replaces changed years together. SQLite stores the full compressed JSON item, including rejected records. Meta SHA-256 and size checks detect corruption. HTTPS or the trusted mirror supplies authenticity. A failed refresh leaves the last committed catalog. Keep free space for the database and its transaction journal.
For scheduled refreshes on a separate Debian management host, install feed.py as a root-owned read-only file in /opt/pr0tect. Place pr0tect-cve.service and pr0tect-cve.timer in /etc/systemd/system and enable the timer with systemctl enable --now pr0tect-cve.timer. The service runs with a dynamic user. It writes /var/lib/pr0tect-cve/catalog.db and checks for updates daily after 05:00 UTC. Monitor service failures and provide a consistent SQLite snapshot to the authorized projection process. Never copy a live database during a transaction. These units are optional and excluded from the appliance.

Run the collector locally on each authorized Debian endpoint through existing management tooling with its correct LAN address. Merge the resulting arrays on the trusted host. No agent or active scanner is installed. Neighbors on the dashboard only show observed IP and MAC mappings. They cannot establish product identity.

    python3 feed.py --collect 172.20.10.2 > inventory.json
    python3 feed.py catalog.db --project inventory.json rules.json rules.sig authority.pem > projection.json

For projection, pin a distinct trusted Ed25519 feed public key. Supply a detached binary signature over the exact rules file. The signed JSON contains issued and expires as Unix seconds, at most seven days apart, and a templates array. Each template requires id (CVE identifier), product, version, port (TCP), severity (0–10), exposed and exploited (booleans). Only use independently reviewed mappings from the appropriate vendor advisory. No upstream signature subscription is bundled. The tool checks the catalog ID and exact software inventory less than one day old. It cannot infer affected versions or exploitability from a CVE identifier. Software selectors in exported drafts are hashed labels. Keep the original reviewed mappings for comparison.

Under Inspection load the projection as a draft. Inspect the generated policy, reapprove only intended matches, trial and confirm. The appliance trusts its authenticated administrator for the draft. It does not verify feed signatures a second time or expire existing approvals when software changes. Refresh and retire stale rules explicitly. The dashboard limits each list to 64 entries and the request to 32 KiB. Keep a separate inventory of assets that have no trustworthy version evidence.

The local model proposes a two-minute WAN block only after a matching alert, a majority recommendation, approval of the underlying service template and an inbound TCP port mapping. The replay counts matching source, destination and port among the most recent 24 alerts. This is limited event replay. A connection attempt can be legitimate. Review the client, affected service and maintenance windows first. A confirmed block affects all WANs on that translated tuple. Kernel timeouts clear it even if the dashboard disconnects. Reapplying policy can clear it early. There is no packet replay, exploit-specific signature synthesis, full inline Suricata verdict path or automatic anomaly enforcement.

### WAN monitoring

Optionally supply one approved public off-link ICMP target per WAN in interface order. The monitor requires both first-hop ARP and a reply through the selected interface. Output and reply permissions are scoped to each probe. Verify the hosts answer reliably. One remote failure can make a working path appear down. Connection marks pin forwarded replies and existing connections to their original WAN. Explicit policies stay pinned even when a default route is withdrawn. Do not expect live sessions to migrate between public IPs. Test each WAN with real providers before relying on the policy.

### Administration and standby

Option 10 enrolls a time-based authenticator for console login. Verify the clock, secure console recording and back up the disk before enrollment. Keep the seed offline. Reuse within a time step is denied. No clock synchronization or self-service recovery is provided. The seed and appliance configuration reside on an unencrypted boot volume. Option 11 issues a temporary viewer credential. The supervisor denies configuration and update writes. Viewers can see policy, inventory and events. Build 17 uses a session role. Development builds also support named console users as described below. The temporary web password remains a bearer credential.

### Operator controls on the development branch

The historical Build 17 downloads predate these features. The current Build 19 ISO includes them. Use an isolated lab with a private console and a reliable real-time clock. Never record enrollment screens. TOTP keys are stored on the same unencrypted boot volume as the owner key.

1. Sign in as the original admin. Use option 10 to enable owner TOTP. Only this account can commit trial boots, enroll users or manage the directory.
2. Choose option 13 to create up to 32 named accounts. Use a lowercase name starting with a letter, followed by letters, digits, underscores or hyphens. Confirm the role and username. Enter a unique 15–128 character passphrase twice and pair the printed key with an authenticator. Enter a current code, then wait for the next 30-second period before signing in. A failed enrollment saves nothing.
3. Give viewers a configured private LAN before using option 11. Named viewers cannot choose a management path or write policy. Administrators are trusted with routing, power controls, appliance settings and signed updates. Named administrators cannot change owner credentials.
4. Open **Users & 2FA** as the owner to disable or enable an operator. To change role or replace credentials, disable the account, remove it and repeat console enrollment. Always close management before leaving the console. Sign out ends the temporary listener and rolls back an unconfirmed network trial.
5. Use **Settings** for the appliance display name, site, maximum HTTPS lifetime, console menu timeout, refresh period, memory threshold and failed sign-in threshold. These settings persist separately from network backups. The menu timeout covers console input, not browser inactivity. The HTTPS time limit applies even while active.
6. Open **Alerts** to filter local events or export a JSON snapshot. Acknowledging an active condition records the operator without clearing the fault. Resolution requires a later healthy sample. The overview highlights unacknowledged events. Enable browser sound per tab for new incidents.

Health alerts sample on refresh, including links, first-hop probes, WAN DHCP, stopped services, memory pressure and the latest Suricata match. A short incident between samples can be missed. Console login alerts count consecutive failures within a login attempt sequence. Only the latest 64 events and current conditions are held in RAM. This is not a durable audit log. No remote notifications are sent.

### Backup and standby

On Management use a unique passphrase of at least 16 characters to export a committed network configuration. Browser Web Crypto uses PBKDF2-SHA256 with 600,000 iterations and AES-256-GCM. Retain the passphrase separately. Restore into a draft on matching ports, then review and trial it. System credentials, MFA, VPN private keys, leases, active connections and update trust are outside the backup.

For a cold standby, isolate its data ports, disable routing, and use a separate management NIC. Stage the encrypted export after checking named ports against physical labels. Only the exported file is encrypted. The staged copy is plaintext on the standby disk. Fence the old gateway by physically disconnecting or powering it down. Select option 12, confirm FENCED and type KEEP within 90 seconds after checking connectivity. Reconfigure VPN peers for the new public key. The operator is responsible for fencing. There is no quorum, configuration replication, state sync or automatic failover.

### Physical and signing acceptance

Use the dedicated hardware instructions below with a spare blank device. Record model, firmware, console, NIC PCI IDs, storage and boot media. Verify installation, offline slot comparison with acceptance.py, cold boot, management isolation, DHCP renewal, DNS, forwarding, packet loss under load, individual ISP disconnects, failed upgrade recovery and power loss. Keep this evidence separate from emulation.

    python3 acceptance.py disk-copy.raw pr0tect-17.p0u lab17.pub e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31

The verifier requires mtools, OpenSSL and the trusted public key. PROFILE=production requires PRODUCTION_PIN matching the DER public key SHA-256 and rejects this lab key. This safeguard alone cannot authorize a production release. An approved isolated signer, signed boot chain, independently authenticated media and physical results are still required.

## Hardware and deployment

Use 2 or more x86-64 cores, 2 GiB or more RAM (4 GiB suggested for inspection) and one dedicated empty internal disk (1 GiB or larger recommended). Use either legacy BIOS or UEFI in an isolated lab; the development media is unsigned and does not support Secure Boot. No 4Kn support. Use two separate wired NICs for LAN and WAN. Add one NIC per additional WAN and optionally one for dedicated management. Record MAC addresses. Keep WAN physically separate from management. No software can identify a miswired cable during first setup. Leave WAN cables disconnected until roles are configured.

**Proxmox and similar VMs**

Use SeaBIOS or q35 with OVMF and an EFI variables disk without pre-enrolled keys. Attach an optional serial port 0 as a socket and a blank VirtIO Block or VirtIO SCSI drive. Attach separate VirtIO ports for simulated WAN and LAN on isolated bridges. For a management VLAN, pass the tag through to the guest. If the hypervisor strips the tag, use the guest interface without a VLAN suffix. Attach the ISO as a CD and explicitly put the CD first for setup. After installation remove it and select the data disk as the first boot device. Do not boot into the firmware shell.

**Dedicated hardware**

Use a spare test machine. Disconnect all unrelated disks. Write the ISO as a raw disk image to a spare USB drive using a trusted imaging utility. This erases the USB drive. Select its UEFI entry from the firmware boot menu. Choose the local-console GRUB entry for a keyboard and display, or use serial 115200 8N1. The first entry defaults to the local graphical console; select serial explicitly if using it. The installed disk uses an MBR type EF boot partition and embedded legacy GRUB core; both firmware modes use the same slot selection. Firmware compatibility varies. Legacy BIOS USB boot has not been validated. Raw UEFI USB boot is intended for installation only. The installer deliberately omits USB mass-storage drivers.

Driver families included are AHCI/SATA, NVMe, VirtIO Block and SCSI, Intel e1000/e1000e, igb, igc, ixgbe and i40e, Realtek r8169 and VMware vmxnet3, plus xHCI/EHCI and standard HID keyboards. The image does not bundle additional vendor firmware. Driver inclusion is not evidence of device compatibility. Check NIC discovery at the console before connecting any uplink. An optional Hyper-V module can report unavailable on other platforms.

**Install**

The installer looks for one supported nonremovable disk and checks its logical sector size, initial 385 MiB and last 64 KiB. This cannot prove the disk is empty. Never use a disk containing wanted data. Verify model, identifier, sector count and target name, then answer Yes only after checking that the listed device is the intended blank disk. Press Enter or answer No to cancel without disk writes. The installer writes a partition table and 385 MiB image. Wait for readback verification and shut down. Remove setup media. Select the installed disk at next boot.

## First boot: configure networking

1. Create the local administrator passphrase, then log in as admin.
2. Option **1** lists actual detected adapters with device name, stable number, MAC, link and current IPv4. Match the MAC to the VM settings or physical port.
3. Option **9** shows the same numbered NIC list when choosing WAN and LAN. Enter the ID, device name or exact MAC. A NIC assigned to WAN cannot also be LAN.
4. Choose DHCP or static WAN. Static WAN requires the address/prefix and an on-link gateway. Enter the fixed private LAN address as CIDR or an address plus a dotted netmask. Enable LAN DHCP only on an isolated segment with no other server.
5. Review and confirm the timed trial. If the ISP sends no valid DHCP lease, a basic configuration keeps private LAN available and disables forwarding. Option **14** retries primary WAN DHCP; no fictional WAN address is assigned. Advanced WAN configurations still fail closed rather than partially applying.
6. Option **3** opens private HTTPS on the configured LAN for the bounded management session. Follow the console's fingerprint and temporary sign-in instructions. Confirm that management is never on WAN. Forwarding policy is default deny until rules are created.
7. Reboot and verify both adapter identities and addresses, routes and web access.

## Console and recovery

Control physical, serial and hypervisor console access. Anyone with console access before enrollment could claim the administrator account. Set a unique 15–128 character passphrase and repeat it. Spaces are accepted and there is no uppercase, digit or symbol composition rule. Sign in as admin with that password. No default password or SSH service. The boot volume stores a salted PBKDF2 verifier. The local menu locks after five minutes waiting for input. Failed logins incur escalating delays. Do not record credentials or console output containing temporary web passwords.

| Option | Function |
| --- | --- |
| 1 | List interface addresses and MACs |
| 2 | Show routes |
| 3 | Open the HTTPS dashboard |
| 4 | Shut down |
| 5 | Inspect nftables policies and counters |
| 6 | Clear routing and rule configuration after RESET confirmation |
| 7 | Change the admin password |
| 8 | Restart after confirmation |
| 9 | Set WAN, LAN and gateway with a default-deny ruleset |
| 10 | Enroll TOTP |
| 11 | Open viewer HTTPS |
| 12 | Promote a fenced standby |
| 13 | Add an operator with mandatory TOTP (development only, owner required) |
| 0 | Log out |

Option 9 replaces all rules, mappings, aliases, LAN services and backup links. Prefer the dashboard to edit an existing configuration. Use option 6 on the isolated console if a bad configuration blocks management. Neither resets the password. A lost password needs a trusted disk backup or reinstallation. Protect backups as secrets.

## HTTPS dashboard

**Development interface** — Open Overview for WAN throughput, link state, routing and recent changes. The first sample establishes a baseline. The next successful refresh supplies rates. History stays in this page for up to 60 samples per uplink. A counter reset, device change, reboot or gap over 20 seconds starts a new series. **Stale data** means the last successful refresh is over 20 seconds old. Refresh and check management connectivity before relying on old values. Live status describes dashboard data freshness, not internet reachability.

Use the navigation rail on desktops or scroll the navigation strip on narrow screens. Switching themes does not submit or discard a draft. Use Firewall to review rules in numbered order. The historical Build 17 download retains the earlier layout; Build 19 includes the current layout.

Use console option 3 for each maintenance window. Choose one management path.

- Shared LAN on two NICs — select the LAN device, for example eth1. Its configured IP is reused. On a fresh install enter a private address such as 172.20.10.1/24 and use that same device and address for LAN on the Network page. All clients on that subnet can reach the login during the session.
- Optional port — choose an unused NIC such as eth2 and a separate private subnet.
- Management VLAN — enter a LAN or unused parent with a tag such as eth1.30 and a separate private address such as 10.30.0.1/24. Use VLAN IDs 1 through 4094. Limit switch membership to administrative ports. A WAN cannot serve as the parent.

The console controls management placement. The dashboard displays the current path. From a workstation on that subnet open the printed HTTPS URL on port 8443. Verify the SHA-256 fingerprint at the console before entering credentials. Use the role and the new random web password printed for that session. The certificate and web password expire with that session. Use a private browser window. Close it after use. The console is occupied during the management window. The dashboard closes after approximately 30 minutes, a completed upload or repeated authentication failures. Configured routing continues. Return to the console for a fresh session.

- Overview shows link state, addresses, traffic totals, forwarding, uptime, routes and recent changes.
- Network sets separate static WAN and LAN addresses and an on-link WAN gateway. Enable routing here before reviewing any rules. A disabled draft clears the network configuration when committed.
- Gateways & routes supports a preferred WAN and up to three ordered backups on distinct IPv4 networks. Set each interface, IP/prefix and directly connected next hop. Three consecutive failed gateway checks remove an active default. A standby needs two successes. Four successes restore a preferred link while another link is active. Probe rounds include three seconds of sleep plus probe time. Without an eligible WAN the default is withdrawn. Single-WAN monitoring requires a probe target.
- Configure up to 32 static routes through a WAN next hop. These stay pinned during failover. Avoid overlapping prefixes. Per-WAN firewall selection filters traffic after route selection. It does not steer traffic.
- Firewall uses ordered first-match LAN-to-WAN rules. Set source and destination IPv4 CIDRs, protocol and optional single destination port. A blank port matches any port. Unmatched traffic is denied. There is no automatic outbound allow.
- NAT supports outbound masquerading and source-restricted inbound TCP/UDP port mappings. Each mapping creates its matching inbound permission. Select the inbound WAN explicitly. Replies must already route through that WAN. Port 8443 stays reserved. The upstream needs a return route when masquerading is off. Existing tracked connections may persist after policy edits.
- Diagnostics displays active rules, packet counters, memory and current-boot configuration events. Counters reset on policy replacement.
- Updates accepts a newer signed .p0u file. Confirm downtime, wait for verification and use the console to finish.

Review changes checks the generated policy using nftables. Apply starts a 120-second trial. Test connectivity and choose Keep changes, or roll back. Changes apply as one configuration and can temporarily interrupt traffic. If confirmation expires the previous policy is restored. Saved WAN/LAN assignments require matching device names and MACs on reboot. Reassign in the console if the hardware changes. The boot partition normally stays read-only.

### Isolated example

| Role | Address |
| --- | --- |
| Management | 10.0.2.15/24 |
| WAN | 192.168.44.2/24, gateway 192.168.44.1 |
| LAN | 172.20.10.1/24 |
| LAN test host | 172.20.10.2/24, gateway 172.20.10.1 |

Use LAN source 172.20.10.0/24 and destination 192.168.44.1/32 with TCP port 80 and accept. Test a separate mapping from WAN source 192.168.44.1/32 on TCP 8080 to 172.20.10.2 port 80. Check the counters, then remove the test mapping. Assign static client addresses and DNS independently or configure the optional services below.

## Build 13 changes

Build 12 was reserved for upgrade testing. The new features default to off. Older configurations can be read. Take a disk backup before upgrading because a prior image may reject a newer saved configuration. Keep the first management session on a separate, statically addressed interface. Confirm a trial only after checking actual routes, WAN addresses, DNS, reachability and interface roles. Manual actions now wait for an in-progress dashboard refresh. Expired or changed trials require a new review.

### Zones and WireGuard

- Use Zones & VPN to create up to 16 VLANs on the physical LAN trunk. Add each tag to your isolated switch or hypervisor trunk. Reserve separate subnets for management, LAN, VPN, VLANs and all WANs. The exact management VLAN cannot also be a data zone.
- Choose names such as Guest or Office. Every zone starts isolated. In Firewall set From to the exact zone name, To to WAN or another internal zone, and set the source subnet and destination. Inter-zone rules use Egress all. Existing LAN rules continue to target WAN only. A matching return path is allowed for established traffic. Outbound masquerade covers enabled zones. Port mappings still target untagged LAN.
- For a WireGuard server, enter a private tunnel address such as 172.21.0.1/24, a UDP listen port and one unique public key and tunnel IP per peer. Peers are assigned individual /32s. Use the displayed server public key on the remote device. The endpoint is the primary WAN. Configure the remote peer to route only approved subnets into the tunnel. Add VPN-to-LAN rules explicitly. This is a remote-access listener, without automatic endpoint failover or IPsec.
- The server key is generated locally at first activation and persists even after trial rollback. No private key field is exposed in the UI. The disk is unencrypted. Restrict physical access and protect disk backups. Use lab-only keys.

### Address assignment and DNS

- For primary WAN DHCP enable the checkbox on Network and leave both WAN address and gateway blank on first use. A review before discovery uses a placeholder address. Verify the actual leased values before confirmation. The server must supply a subnet mask, an on-link router and at least a one-minute lease. The appliance ignores DHCP-provided DNS. Standby WANs remain static. Same-address renewals continue automatically. A lost or changed lease brings the interface down for administrator review. Reapply to acquire new addressing.
- For DHCP relay, disable the local DHCP server and specify the existing server's untagged LAN address on a VLAN row. Configure a matching scope on that server, a route back to the tagged network and the VLAN gateway in its DHCP options. The untagged LAN server and VLAN relay are mutually exclusive. The local DNS listener is for untagged LAN.
- Services supports explicit private IPv4 host records for approved internal names. For example, office.home.arpa can point to 172.20.10.2. Use lowercase names. Rebinding protection stays on for forwarded DNS. The original upstream.test fixture used a documentation address filtered by rebinding protection and an upstream that refused AAAA queries. A corrected isolated fixture needs a permitted A answer and a local authoritative suffix returning NODATA for absent AAAA records. Never create a public DNS record for this test.

### Firewall rules and traffic

- Define network aliases on Aliases. A source alias must be entirely inside the source zone. Use @Name in source or destination. Define port groups with comma-separated numbers and use @Group in a TCP or UDP port field.
- Set weekly schedules in UTC with three-letter day names and a same-day start and end. The start is inclusive and the end exclusive. Split overnight schedules. Set the machine clock before relying on schedules. No time synchronization service is configured. Existing conntrack state is not explicitly cleared at a schedule boundary.
- Set Log to yes per rule. Diagnostics reads up to 50 recent matching packet records from the volatile kernel ring. Logging is rate limited separately from the decision. Logs can include client and destination addresses. There is no durable audit trail.

### Multi-WAN options

Leave weights empty for ordered failover. Otherwise supply a weight from 1 to 100 for every WAN under Gateways & routes. The kernel hashes flows across routes. This does not combine links for one transfer or guarantee a bandwidth ratio. First-hop checks remove failed next hops. The dashboard shows eligible links.

Policy routes select an explicit WAN by incoming zone, source and destination prefixes. More-specific main-table routes, including directly connected networks and static routes, take precedence. Policies are evaluated in order. A selected gateway can become unavailable. Policy routes are pinned, with no automatic substitution. Reverse-path filtering on policy WANs uses loose mode for asymmetric replies. Firewall rules still govern forwarding. Verify return paths before enabling inbound NAT on multiple WANs.

### Passive inspection and local recommendations

Use Inspection to inventory exact LAN addresses and product labels, then define TCP service templates. Use lowercase identifiers. A template becomes eligible only where a declared product matches. The preview lists matched counts and generated Suricata signatures. To enable a template, add its ID to the approval list and review the trial. An approved ID remains approved for future matching assets. Recheck approvals after changing inventory. Devices with no matching entries receive no additional service signatures.

The offline three-nearest-neighbor classifier uses administrator-reviewed examples of severity, exposure and exploitation. With fewer than three examples it abstains. Recommendations do not activate signatures, change forwarding or block traffic. No cloud prompts, raw signature imports or model-generated commands are accepted. The packaged Suricata engine passively observes the LAN for TCP connection attempts to approved services. This does not identify exploits or provide full CVE coverage. Alert output is bounded to 4 MiB per activation and the dashboard reads a recent tail. Reapply to restart a stopped sensor. Disabling inspection and changing rules can clear the alert history.

Check [Debian's Suricata tracker](https://security-tracker.debian.org/tracker/source-package/suricata) and the replacement services before further testing. Unresolved issues block production readiness. Keep the lab isolated from untrusted inputs and avoid live secrets.

## LAN services introduced in Build 11

LAN services are optional and remain off when loading a Build 9 configuration. Use an isolated lab with trusted peers only. The signed development bundle replaces the OS in the inactive slot. Back up the VM or disk first. A return to Build 9 after saving Build 11 settings can leave routing disabled because older versions reject unknown fields.

### Services

1. Configure the LAN on Network first. Keep a static IP on the administration workstation outside the lease pool. Use an isolated switch or virtual bridge with no other DHCP server.
2. Enable DNS on Services. Supply one to three trusted upstream IPv4 addresses reachable through WAN, separated by commas. The LAN router serves TCP and UDP DNS on port 53 and answers gateway.home.arpa locally. Upstream queries are unencrypted. No DNSSEC validation or encrypted upstream transport. Rebinding protection can prevent private split-DNS answers.
3. Optionally enable DHCP. Choose a contiguous pool of at most 512 addresses, excluding the router and port forward targets. A lease lasts 5 to 10080 minutes. Add up to 64 unique unicast MAC reservations outside the dynamic pool. A reservation does not authenticate a device.
4. Review the full draft and generated rules. Start the 120-second trial, renew a disposable client and check its gateway and DNS. Confirm or roll back. A client may retain a lease after rollback. Renew test clients manually. Reservations persist on confirmation. Dynamic lease records use RAM and are lost at reboot. Check for conflicts before reconnecting existing clients.
5. Check the live status and lease table on Services. A stopped service requires administrator attention. Inspect settings and reapply. A startup failure aborts the trial. No automatic service restart or lease replication.

Unbound drops privileges. The client, server and relay use separate restricted service identities. The generated policy limits local service requests to LAN. LAN clients can still contact external DNS servers if your outbound rules permit it. DNS use does not require an outbound web allow rule.

### Firewall aliases

On Aliases, create a named group such as PrivateRanges with 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16. Enter @PrivateRanges as a LAN rule destination. Use explicit exceptions above broader denies. Aliases support up to 32 groups of 32 IPv4 networks each. Names start with a letter and use up to 24 letters, digits or underscores. Matching is case sensitive. The 32 KiB request cap may limit combined configurations. The policy compiler merges overlapping entries. Undefined references are rejected.

### Security review required

Build 15 removes dnsmasq. Reassess the full dependency set before further distribution. Mixing sid inspection packages with trixie requires independent maintenance and compatibility testing. Use isolated test clients and upstreams only.

## Multi-WAN acceptance checklist

Use test networks only. Identify each NIC by MAC. Configure the primary and a backup, set explicit allow rules for test traffic, and review the generated policy. Confirm the live routes and management access before keeping changes. Disconnect the preferred test gateway, open a new connection, verify the new default in Overview and reconnect the gateway. Verify the return path again. Existing sessions may reset. Repeat after reboot.

Verify probing during simultaneous upstream loss and recovery. Monitor supervision, dynamic routing, real ISP symmetry, redundant peers, IPv6, independent audit logging, packet-level replay and production release verification remain open.

## Update safety

The supervisor checks Ed25519 signatures, size, version and digest. It writes the inactive kernel and initramfs and verifies readback before a trial restart. From build 34, use the enrolled owner account and reconnect to private HTTPS after trial startup. Verify the fingerprint and connectivity, then click **Confirm system update** during the five-minute window. MFA owners still authenticate locally to unlock their temporary HTTPS token. A missing private profile, logout before confirmation or session timeout rolls the appliance back. Older builds may still prompt for console confirmation. If boot hangs, reset the VM or machine. There is no hardware watchdog. Both slots share a FAT volume and one loader. Boot files and the password database can be modified by someone with raw disk access. Builds before 7 lack the login gate. Older firmware may reject a saved multi-WAN configuration. Save your settings separately before upgrading. Preserve a trusted offline backup. Secure Boot, encrypted state, independent audit and production signing are outstanding.

### GitHub channel and local files

Use **Updates → Check GitHub for updates** on builds 34 and later. This is an explicit administrator action. The management browser must reach the fixed raw GitHub path on main. No GitHub account token, session cookie or referrer is sent. The stable channel requires a published manifest and compatible signed package. Until one is available the page reports an unavailable channel. Uploading an existing compatible signed .p0u remains supported. An installer ISO cannot be uploaded as an update.

For the inherited build 33 lab trust cohort only, lab_bundle.py prepares a detached header from a reviewed kernel, initrd, build number and trusted public key. The authorized offline signer must independently check source, version and component hashes before signing. Supply its response with --signature to verify and assemble the package. Never commit signing keys. prepare_channel.py checks a completed signed package against the enrolled public key before writing a new staging directory with digest-addressed parts and stable.json. Publish reviewed parts before the manifest under os/channel on main only after all release gates pass. Never publish a lab package on the stable channel.

## Rebuild

Use a non-root trixie build host with a C toolchain, static libc, Python 3, make, patch and tar. The ISO source directory includes the verified source archives and the two local patch and build scripts. Rebuild both into one trusted, empty output directory. Extract the pinned binary dependencies into PREFIX separately.

    export BUSYBOX_DIR="$(mktemp -d)"
    bash os/appliance/build-busybox.sh /path/to/source "$BUSYBOX_DIR"
    bash os/appliance/build-relay.sh /path/to/source "$BUSYBOX_DIR"
    python3 os/appliance/offline_report.py > pr0tect-17-Migration-Review.html

The BusyBox and relay Debian binaries in the extraction tree supply notices. The runtime executables come from BUSYBOX_DIR. Use the exact pinned sources and review build output, including compiler warnings. No reproducible-build attestation is claimed.

Check inputs.sha256 against downloaded archives before extracting. See software for the runtime input versions. Use an isolated extraction tree for the pinned sid Suricata package and its newer libraries. Do not upgrade the host to sid. Use a disposable non-root Debian 13 amd64 builder with a readable Debian 13 kernel and matching xz-compressed modules, busybox-static, python3.13-minimal, libpython3.13-minimal, libpython3.13-stdlib, openssl, libssl3t64, libzstd1, libbz2-1.0, liblzma5, libffi8, libc6, libexpat1, zlib1g, grub-common, grub-pc-bin, grub-efi-amd64-bin, nftables, libnftables1, libedit2, libmnl0, libnftnl11, libxtables12, libjansson4, libgmp10, libtinfo6, libbsd0, libmd0, iproute2, libbpf1, libelf1t64, libcap2, libselinux1, libpcre2-8-0, unbound, dhcp-helper, libpython3.13, libprotobuf-c1, libnghttp2-14, libdbus-1-3, libhogweed6t64, libidn2-0, libnetfilter-conntrack3, libnettle8t64, libnfnetlink0, libunistring5, libsystemd0, suricata, wireguard-tools, their linked libraries listed in build.sh, xz-utils, cpio, mtools, xorriso, a C compiler and static libc development files (for the read-only installer disk scanner). Review package security updates and licensing before each build. From the repository root use a protected directory outside the checkout for the key.

    umask 077
    export SIGNING_KEY="$HOME/protect-lab-signing.pem"
    test ! -e "$SIGNING_KEY" && openssl genpkey -algorithm Ed25519 -out "$SIGNING_KEY"
    export KERNEL=/boot/vmlinuz-6.12.117+deb13-amd64
    export STDLIST="$(mktemp)"
    dpkg-query -L libpython3.13-minimal libpython3.13-stdlib > "$STDLIST"
    bash os/appliance/build.sh

Replace KERNEL with your actual supported kernel path. PREFIX may point to a tree of extracted authenticated Debian packages. The build emits the installer, initial bundle and test update in os/dist. To sign the next independently reviewed image use the same key and an increasing version.

    UPDATE_VERSION=26 bash os/appliance/build.sh

Run python3 os/appliance/network_smoke.py for a fresh isolated installer/NIC/DHCP/static/reboot regression, or python3 os/appliance/smoke.py with pexpect, QEMU x86, SeaBIOS and OVMF installed for a disposable software-emulated VM test. Set LAB_FIRMWARE=bios for SeaBIOS or LAB_FIRMWARE=uefi for OVMF, LAB_PORT for another loopback port, QEMU_DATA and OVMF for custom firmware paths. This test never targets a physical drive.
