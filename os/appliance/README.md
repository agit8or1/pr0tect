# pr0tect OS 11 · LAN services and multi-WAN lab

This x86-64 UEFI image installs a static IPv4 router with an authenticated local console and temporary HTTPS management. It is for isolated evaluation. Do not replace a production firewall or connect a public WAN. This image does not contain the standalone Gateway application, Suricata, AI enforcement, VPN, IPv6 routing or high availability.

## Pick one installation path

- Fresh VM or dedicated test machine — use pr0tect-os-11.iso. Verify the file against pr0tect-os-11-SHA256SUMS.txt from a trusted channel. The ISO is unsigned. The checksums detect corruption but do not authenticate the publisher.
- Existing compatible lab installation — take a powered-off snapshot or disk backup. Upload pr0tect-11.p0u from the existing update page. Use the same test signing authority. Do not reinstall. A mismatched trust key requires a separately signed package or a clean installation. The package replaces the kernel and initramfs, leaving the installed EFI loader, boot menu and installer unchanged.
- pr0tect-12.p0u is an optional same-feature test of the new update page. It increments the build number. It is not required to use build 11. Version checks reject same-version and older uploads.

## Hardware and deployment

Use 2 or more x86-64 cores, 2 GiB or more RAM and one dedicated empty internal disk (1 GiB or larger recommended). Use UEFI with Secure Boot off in the isolated lab. No BIOS or 4Kn support. Use two separate wired NICs for LAN and WAN. Add one NIC per additional WAN and optionally one for dedicated management. Record MAC addresses. Keep WAN physically separate from management. No software can identify a miswired cable during first setup. Leave WAN cables disconnected until roles are configured.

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
- Gateways & routes supports a preferred WAN and up to three ordered backups on distinct static IPv4 networks. Set each interface, IP/prefix and directly connected next hop. Three consecutive failed gateway checks remove an active default. A standby needs two successes. Four successes restore a preferred link while another link is active. Probe rounds include three seconds of sleep plus probe time. Without an eligible WAN the default is withdrawn. Single-WAN mode does not run the monitor.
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

## Build 11 changes

Build 10 was set aside for upgrade testing. The new settings are optional and remain off when loading a Build 9 configuration. Use an isolated lab with trusted peers only. The signed development bundle replaces the OS in the inactive slot. Back up the VM or disk first. A return to Build 9 after saving Build 11 settings can leave routing disabled because older versions reject unknown fields.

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

Gateway ARP detects first-hop loss only. An ISP can lose transit while its gateway continues replying. No end-to-end probes, load balancing, source-based routing, dynamic routing or guaranteed symmetric inbound NAT. The monitor requires a working process. If telemetry disappears, inspect the routing table locally. Traffic charts use samples during the open browser session and independent vertical scales.

## Roadmap beyond this lab

1. Add end-to-end gateway probes, policy routing, weighted WAN selection, symmetric NAT replies, link-state alarms, monitor supervision and configuration recovery across OS downgrades.
2. Add VLAN data interfaces, zones, WAN DHCP client, DHCP relay, IPv6, port and source aliases, schedules, connection limits, shaping, state inspection and targeted state reset.
3. Add VPN, dynamic routing, redundant peers, encrypted backups, MFA, role-based administration and external audit logs. Test physical NICs and signed boot before production.
4. Connect signed CVE and rule feeds, asset inventory and Suricata. Retain baseline coverage on unknown assets. Gate model suggestions behind validation, replay, shadow observation, operator approval, audit and rollback. Keep packet forwarding independent of AI.

## Update safety

The supervisor checks Ed25519 signatures, size, version and digest. It writes the inactive kernel and initramfs and verifies readback before a trial restart. On first upgrade from an older lab image, enroll the local password. Complete login within four minutes of trial start, then enter KEEP within 120 seconds. Declining reboots to the stable slot. If boot hangs, reset the VM or machine. There is no hardware watchdog. Both slots share a FAT volume and one loader. Boot files and the password database can be modified by someone with raw disk access. Builds before 7 lack the login gate. Older firmware may reject a saved multi-WAN configuration. Save your settings separately before upgrading. Preserve a trusted offline backup. Secure Boot, encrypted state, independent audit and production signing are outstanding.

## Rebuild

Use a disposable non-root Debian 13 amd64 builder with a readable Debian 13 kernel and matching xz-compressed modules, busybox-static, python3.13-minimal, libpython3.13-minimal, libpython3.13-stdlib, openssl, libssl3t64, libzstd1, libbz2-1.0, liblzma5, libffi8, libc6, libexpat1, zlib1g, grub-common, grub-efi-amd64-bin, nftables, libnftables1, libedit2, libmnl0, libnftnl11, libxtables12, libjansson4, libgmp10, libtinfo6, libbsd0, libmd0, iproute2, libbpf1, libelf1t64, libcap2, libselinux1, libpcre2-8-0, dnsmasq-base, libdbus-1-3, libhogweed6t64, libidn2-0, libnetfilter-conntrack3, libnettle8t64, libnfnetlink0, libunistring5, libsystemd0, xz-utils, cpio, mtools and xorriso. Review package security updates and licensing before each build. From the repository root use a protected directory outside the checkout for the key.

    umask 077
    export SIGNING_KEY="$HOME/protect-lab-signing.pem"
    test ! -e "$SIGNING_KEY" && openssl genpkey -algorithm Ed25519 -out "$SIGNING_KEY"
    export KERNEL=/boot/vmlinuz-6.12.117+deb13-amd64
    export STDLIST="$(mktemp)"
    dpkg-query -L libpython3.13-minimal libpython3.13-stdlib > "$STDLIST"
    bash os/appliance/build.sh

Replace KERNEL with your actual supported kernel path. PREFIX may point to a tree of extracted authenticated Debian packages. The build emits the installer, initial bundle and test update in os/dist. To sign the next independently reviewed image use the same key and an increasing version.

    UPDATE_VERSION=13 bash os/appliance/build.sh

Run python3 os/appliance/smoke.py with pexpect, QEMU x86, SeaBIOS and OVMF installed for a disposable software-emulated VM test. Set LAB_PORT for another loopback port, QEMU_DATA and OVMF for custom firmware paths. This test never targets a physical drive.
