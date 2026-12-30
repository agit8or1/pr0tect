# pr0tect OS 13 · Routing and inspection lab

This x86-64 UEFI image installs an IPv4 router with an authenticated local console and temporary HTTPS management. It is for isolated evaluation. Do not replace a production firewall or connect a public WAN. This image does not contain the standalone Gateway application, automated AI enforcement, IPsec, IPv6 routing or high availability.

## Pick one installation path

- Fresh VM or dedicated test machine — use pr0tect-os-13.iso. Verify the file against pr0tect-os-13-SHA256SUMS.txt from a trusted channel. The ISO is unsigned. The checksums detect corruption but do not authenticate the publisher.
- Existing compatible lab installation — take a powered-off snapshot or disk backup. Upload pr0tect-13.p0u from the existing update page. Use the same test signing authority. Do not reinstall. A mismatched trust key requires a separately signed package or a clean installation. The package replaces the kernel and initramfs, leaving the installed EFI loader, boot menu and installer unchanged.
- pr0tect-14.p0u is an optional same-feature test of the new update page. It increments the build number. It is not required to use build 13. Version checks reject same-version and older uploads.

## Hardware and deployment

Use 2 or more x86-64 cores, 2 GiB or more RAM (4 GiB suggested for inspection) and one dedicated empty internal disk (1 GiB or larger recommended). Use UEFI with Secure Boot off in the isolated lab. No BIOS or 4Kn support. Use two separate wired NICs for LAN and WAN. Add one NIC per additional WAN and optionally one for dedicated management. Record MAC addresses. Keep WAN physically separate from management. No software can identify a miswired cable during first setup. Leave WAN cables disconnected until roles are configured.

**Proxmox and similar VMs**

Use q35, OVMF, an EFI variables disk without pre-enrolled keys, serial port 0 as a socket and a blank VirtIO Block drive. Attach separate VirtIO ports for simulated WAN and LAN on isolated bridges. For a management VLAN, pass the tag through to the guest. If the hypervisor strips the tag, use the guest interface without a VLAN suffix. Attach the ISO as a CD and explicitly put the CD first for setup. After installation remove it and select the data disk as the first boot device. Do not boot into the firmware shell.

**Dedicated hardware**

Use a spare test machine. Disconnect all unrelated disks. Write the ISO as a raw disk image to a spare USB drive using a trusted imaging utility. This erases the USB drive. Select its UEFI entry from the firmware boot menu. Choose the local-console GRUB entry for a keyboard and display, or use serial 115200 8N1. The first entry defaults to serial. Choose local on subsequent boots if needed. The installed disk uses an MBR type EF boot partition. Firmware compatibility varies. Raw USB boot is intended for installation only. The installer deliberately omits USB mass-storage drivers.

Driver families included are AHCI/SATA, NVMe, VirtIO Block and SCSI, Intel e1000/e1000e, igb, igc, ixgbe and i40e, Realtek r8169 and VMware vmxnet3, plus xHCI/EHCI and standard HID keyboards. The image does not bundle additional vendor firmware. Driver inclusion is not evidence of device compatibility. Check NIC discovery at the console before connecting any uplink. An optional Hyper-V module can report unavailable on other platforms.

**Install**

The installer looks for one supported nonremovable disk and checks its logical sector size, initial 385 MiB and last 64 KiB. This cannot prove the disk is empty. Never use a disk containing wanted data. Verify model, identifier, sector count and target name, then type the exact ERASE phrase shown. Press Enter otherwise to cancel. The installer writes a partition table and 385 MiB image. Wait for readback verification and shut down. Remove setup media. Select the installed disk at next boot.

## Console and recovery

Control physical, serial and hypervisor console access. Anyone with console access before enrollment could claim the administrator account. Set a unique 15–128 character passphrase and repeat it. Sign in as admin with that password. No default password or SSH service. The boot volume stores a salted PBKDF2 verifier. The local menu locks after five minutes waiting for input. Failed logins incur escalating delays. Do not record credentials or console output containing temporary web passwords.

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
| 0 | Log out |

Option 9 replaces all rules, mappings, aliases, LAN services and backup links. Prefer the dashboard to edit an existing configuration. Use option 6 on the isolated console if a bad configuration blocks management. Neither resets the password. A lost password needs a trusted disk backup or reinstallation. Protect backups as secrets.

## HTTPS dashboard

Use console option 3 for each maintenance window. Choose one management path.

- Shared LAN on two NICs — select the LAN device, for example eth1. Its configured IP is reused. On a fresh install enter a private address such as 172.20.10.1/24 and use that same device and address for LAN on the Network page. All clients on that subnet can reach the login during the session.
- Optional port — choose an unused NIC such as eth2 and a separate private subnet.
- Management VLAN — enter a LAN or unused parent with a tag such as eth1.30 and a separate private address such as 10.30.0.1/24. Use VLAN IDs 1 through 4094. Limit switch membership to administrative ports. A WAN cannot serve as the parent.

The console controls management placement. The dashboard displays the current path. From a workstation on that subnet open the printed HTTPS URL on port 8443. Verify the SHA-256 fingerprint at the console before entering credentials. Use admin and the new random web password printed for that session. The certificate and web password expire with that session. Use a private browser window. Close it after use. The console is occupied during the management window. The dashboard closes after approximately 30 minutes, a completed upload or repeated authentication failures. Configured routing continues. Return to the console for a fresh session.

- Overview shows link state, addresses, traffic totals, forwarding, uptime, routes and recent changes.
- Network sets separate static WAN and LAN addresses and an on-link WAN gateway. Enable routing here before reviewing any rules. A disabled draft clears the network configuration when committed.
- Gateways & routes supports a preferred WAN and up to three ordered backups on distinct IPv4 networks. Set each interface, IP/prefix and directly connected next hop. Three consecutive failed gateway checks remove an active default. A standby needs two successes. Four successes restore a preferred link while another link is active. Probe rounds include three seconds of sleep plus probe time. Without an eligible WAN the default is withdrawn. Single-WAN mode does not run the monitor.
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

Check [Debian's Suricata tracker](https://security-tracker.debian.org/tracker/source-package/suricata) and the dnsmasq tracker before further testing. Unresolved issues block production readiness. Keep the lab isolated from untrusted inputs and avoid live secrets.

## LAN services introduced in Build 11

LAN services are optional and remain off when loading a Build 9 configuration. Use an isolated lab with trusted peers only. The signed development bundle replaces the OS in the inactive slot. Back up the VM or disk first. A return to Build 9 after saving Build 11 settings can leave routing disabled because older versions reject unknown fields.

### Services

1. Configure the LAN on Network first. Keep a static IP on the administration workstation outside the lease pool. Use an isolated switch or virtual bridge with no other DHCP server.
2. Enable DNS on Services. Supply one to three trusted upstream IPv4 addresses reachable through WAN, separated by commas. The LAN router serves TCP and UDP DNS on port 53 and answers gateway.home.arpa locally. Upstream queries are unencrypted. No DNSSEC validation or encrypted upstream transport. Rebinding protection can prevent private split-DNS answers.
3. Optionally enable DHCP. Choose a contiguous pool of at most 512 addresses, excluding the router and port forward targets. A lease lasts 5 to 10080 minutes. Add up to 64 unique unicast MAC reservations outside the dynamic pool. A reservation does not authenticate a device.
4. Review the full draft and generated rules. Start the 120-second trial, renew a disposable client and check its gateway and DNS. Confirm or roll back. A client may retain a lease after rollback. Renew test clients manually. Reservations persist on confirmation. Dynamic lease records use RAM and are lost at reboot. Check for conflicts before reconnecting existing clients.
5. Check the live status and lease table on Services. A stopped service requires administrator attention. Inspect settings and reapply. A startup failure aborts the trial. No automatic service restart or lease replication.

The DNS and DHCP process drops to a dedicated service account. The generated policy limits local service requests to LAN. LAN clients can still contact external DNS servers if your outbound rules permit it. DNS use does not require an outbound web allow rule.

### Firewall aliases

On Aliases, create a named group such as PrivateRanges with 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16. Enter @PrivateRanges as a LAN rule destination. Use explicit exceptions above broader denies. Aliases support up to 32 groups of 32 IPv4 networks each. Names start with a letter and use up to 24 letters, digits or underscores. Matching is case sensitive. The 32 KiB request cap may limit combined configurations. The policy compiler merges overlapping entries. Undefined references are rejected.

### Security review required

The [Debian dnsmasq tracker](https://security-tracker.debian.org/tracker/source-package/dnsmasq) lists unresolved issues for trixie. Treat this as a production blocker. Only use trusted upstreams and clients on isolated networks. DHCPv6, DNSSEC validation, TFTP and relay modes are not configured. This does not resolve all DNS risks. Disable both services when unused.

## Multi-WAN acceptance checklist

Use test networks only. Identify each NIC by MAC. Configure the primary and a backup, set explicit allow rules for test traffic, and review the generated policy. Confirm the live routes and management access before keeping changes. Disconnect the preferred test gateway, open a new connection, verify the new default in Overview and reconnect the gateway. Verify the return path again. Existing sessions may reset. Repeat after reboot.

Gateway ARP detects first-hop loss only. An ISP can lose transit while its gateway continues replying. No end-to-end probes, dynamic routing or guaranteed symmetric inbound NAT. The monitor requires a working process. If telemetry disappears, inspect the routing table locally. Traffic charts use samples during the open browser session and independent vertical scales.

## Roadmap beyond this lab

1. Add end-to-end gateway probes, symmetric NAT replies, link-state alarms, monitor supervision and configuration recovery across OS downgrades.
2. Add IPv6, connection limits, shaping, state inspection and targeted state reset.
3. Add site-to-site VPN, dynamic routing, redundant peers, encrypted backups, MFA, role-based administration and external audit logs. Test physical NICs and signed boot before production.
4. Connect signed CVE and rule feeds, automated asset discovery and vetted baseline Suricata rules. Retain baseline coverage on unknown assets. Gate model suggestions behind validation, replay, shadow observation, operator approval, audit and rollback. Keep packet forwarding independent of AI.

## Update safety

The supervisor checks Ed25519 signatures, size, version and digest. It writes the inactive kernel and initramfs and verifies readback before a trial restart. On first upgrade from an older lab image, enroll the local password. Complete login within four minutes of trial start, then enter KEEP within 120 seconds. Declining reboots to the stable slot. If boot hangs, reset the VM or machine. There is no hardware watchdog. Both slots share a FAT volume and one loader. Boot files and the password database can be modified by someone with raw disk access. Builds before 7 lack the login gate. Older firmware may reject a saved multi-WAN configuration. Save your settings separately before upgrading. Preserve a trusted offline backup. Secure Boot, encrypted state, independent audit and production signing are outstanding.

## Rebuild

Use a disposable non-root Debian 13 amd64 builder with a readable Debian 13 kernel and matching xz-compressed modules, busybox-static, python3.13-minimal, libpython3.13-minimal, libpython3.13-stdlib, openssl, libssl3t64, libzstd1, libbz2-1.0, liblzma5, libffi8, libc6, libexpat1, zlib1g, grub-common, grub-efi-amd64-bin, nftables, libnftables1, libedit2, libmnl0, libnftnl11, libxtables12, libjansson4, libgmp10, libtinfo6, libbsd0, libmd0, iproute2, libbpf1, libelf1t64, libcap2, libselinux1, libpcre2-8-0, dnsmasq-base, libdbus-1-3, libhogweed6t64, libidn2-0, libnetfilter-conntrack3, libnettle8t64, libnfnetlink0, libunistring5, libsystemd0, suricata, wireguard-tools, their linked libraries listed in build.sh, xz-utils, cpio, mtools and xorriso. Review package security updates and licensing before each build. From the repository root use a protected directory outside the checkout for the key.

    umask 077
    export SIGNING_KEY="$HOME/protect-lab-signing.pem"
    test ! -e "$SIGNING_KEY" && openssl genpkey -algorithm Ed25519 -out "$SIGNING_KEY"
    export KERNEL=/boot/vmlinuz-6.12.117+deb13-amd64
    export STDLIST="$(mktemp)"
    dpkg-query -L libpython3.13-minimal libpython3.13-stdlib > "$STDLIST"
    bash os/appliance/build.sh

Replace KERNEL with your actual supported kernel path. PREFIX may point to a tree of extracted authenticated Debian packages. The build emits the installer, initial bundle and test update in os/dist. To sign the next independently reviewed image use the same key and an increasing version.

    UPDATE_VERSION=15 bash os/appliance/build.sh

Run python3 os/appliance/smoke.py with pexpect, QEMU x86, SeaBIOS and OVMF installed for a disposable software-emulated VM test. Set LAB_PORT for another loopback port, QEMU_DATA and OVMF for custom firmware paths. This test never targets a physical drive.
