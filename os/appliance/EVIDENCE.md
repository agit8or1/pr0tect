# Build 13 | Zones, routing and passive inspection

Application source snapshot b1000cee6d8e8f40a5a73770f611498e4dff0bb7 on feature/os-offline-preview. Verified the changed branch files against the local source. This is development evidence for an isolated lab. No public release or customer network deployment.

## Artifacts

    99f4afb1c3e64c95a35c68dbfcf9a13018351e3d066430fade11fed36a0e6cbe  pr0tect-13.p0u
    0258f4abee9a03cf194b765144daf795ba2c289d323036263e456fcd4ea12379  pr0tect-os-13.iso

## Verification

- Passed 18 console, router and edge tests via python3 -m unittest test_console test_router test_edge. Passed three repository engineering checks, Python compilation and bash -n build.sh. The standalone Chromium test in test_dashboard.py forced a pending refresh during Keep changes, observed exactly one confirm request and checked each tab at 390 pixels.
- Verified lab signature, version, payload digest and UEFI boot catalog. Installed from ISO on a blank, disposable VirtIO disk in QEMU q35 with OVMF. Installer readback succeeded. The installed kernel and initramfs matched the signed update byte for byte. Compared the application files and DNS executable extracted from disk against the build inputs. Public key SHA-256 (DER) e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31.
- Development VM trials used isolated QEMU wire peers. The kernel accepted VLAN 30, source and port groups, weekday and clock matches, logging, policy routes and weighted default paths. A separate peer completed a WireGuard handshake. An unauthorized VLAN client request timed out. Suricata running as the dedicated sensor account observed an inbound mapped connection to an approved TCP service and returned the corresponding EVE alert. The classifier and inventory tests asserted abstention without approval and exclusion of nonmatching products.
- A restricted user-mode DHCP fixture omitted the router option. The appliance rejected it and rolled back. On a separate DHCP server fixture the primary acquired 192.168.44.13/24 and installed the default via 192.168.44.1. A tagged client obtained 172.20.30.132 through the VLAN relay from a server on untagged LAN. Rolled the configuration back. These trials preceded the last UI validation and policy-route changes.
- Reproduced the original upstream.test issue with query logging in a disposable guest. The test server returned REFUSED for the AAAA request while DNS rebinding protection rejected 192.0.2.123. Fixed the test fixture by making test an authoritative local suffix and using an allowed synthetic A answer. Confirmed upstream.test resolved through the appliance without disabling rebinding checks.
- A separate Build 11 disk enrolled a local administrator, rejected a bad password and verified an authenticated, certificate-pinned HTTPS upload of Build 13. Slot B booted, the existing account logged in and KEEP committed the trial. This exercised the dashboard upload endpoint via an HTTP client. The separate full 13 to 14 rejection and rollback suite was not run.
- Final packaged guest loaded the signed bundle kernel and initramfs with an enrolled lab disk. The first LAN test peer stalled at a QEMU timer warning. Restarted with separate disposable disks and noapic on the peer VMs. Chromium configured and confirmed a combined trial, checked all 12 tabs at 390 pixels, reordered rules and rolled back. Verified an untagged DHCP reservation, the original mixed DNS query, a local DNS override, gateway DNS and failed DNS access from WAN.
- Verified traffic to the off-link HTTP test destination selected by a LAN policy route, outbound masquerading, inbound TCP mapping and a denied TCP request. The API returned 21 logged packets and the kernel displayed both weighted next hops (3 and 1). No statistical traffic ratio is claimed. The service inventory contained one web host and no Linksys product. Only the web template matched despite both IDs being approved. Observed a 2/3 local classifier vote and a real Suricata alert on the mapped connection. The WireGuard handshake and relayed DHCP exchange were on earlier Build 13 candidates. The final browser test activated the tunnel interface but did not re-test the handshake or relay.

## Remaining limits

The ISO is unsigned. The signing authority is for lab use. No bare-metal validation, long-term lease renewal or change testing, distribution benchmark, sustained traffic, process crash recovery, exhaustive schedule-boundary testing, high availability or production claims. The UI's 32 KiB request limit may constrain combined configurations. ARP checks do not detect all ISP outages. No automatic IPS, CVE feed, LLM-generated rules, cloud telemetry or automatic peer provisioning. The classifier ranks service checks using operator examples. Alerts report connection attempts, not evidence of exploitation.

Do not deploy to untrusted networks. Debian's [dnsmasq](https://security-tracker.debian.org/tracker/source-package/dnsmasq) and [Suricata](https://security-tracker.debian.org/tracker/source-package/suricata) trackers list unresolved issues in trixie. The maintainer must review feature reachability, obtain fixed packages and retest before considering production. No exceptions were approved. Full advisory coverage across dependencies, independent assessment, CI, SAST, secrets and binary provenance checks are incomplete.

## Added build inputs

The ISO includes package copyright files. See inputs.sha256 for the archive pins. Additional inputs compared with Build 11 are listed below.

    gcc-14-base 14.2.0-19
    libcap-ng0 0.8.5-4+b1
    libevent-2.1-7t64 2.1.13-stable-1~deb13u1
    libevent-core-2.1-7t64 2.1.13-stable-1~deb13u1
    libevent-pthreads-2.1-7t64 2.1.13-stable-1~deb13u1
    libgcc-s1 14.2.0-19
    libhiredis1.1.0 1.2.0-6+b3
    libhtp2 1:0.5.50-1+deb13u1
    libhyperscan5 5.4.2-3
    libluajit-5.1-2 2.1.0+openresty20250117-2
    liblz4-1 1.10.0-4
    libmagic1t64 1:5.46-5
    libmaxminddb0 1.12.2-1
    libnet1 1.3+dfsg-2
    libnetfilter-log1 1.0.2-4+b1
    libnetfilter-queue1 1.0.5-4+b1
    libnuma1 2.0.19-1
    libpcap0.8t64 1.10.5-2
    librte-bus-pci25 24.11.8-0+deb13u1
    librte-bus-vdev25 24.11.8-0+deb13u1
    librte-eal25 24.11.8-0+deb13u1
    librte-ethdev25 24.11.8-0+deb13u1
    librte-hash25 24.11.8-0+deb13u1
    librte-ip-frag25 24.11.8-0+deb13u1
    librte-kvargs25 24.11.8-0+deb13u1
    librte-log25 24.11.8-0+deb13u1
    librte-mbuf25 24.11.8-0+deb13u1
    librte-mempool25 24.11.8-0+deb13u1
    librte-meter25 24.11.8-0+deb13u1
    librte-net-bond25 24.11.8-0+deb13u1
    librte-net25 24.11.8-0+deb13u1
    librte-pci25 24.11.8-0+deb13u1
    librte-rcu25 24.11.8-0+deb13u1
    librte-ring25 24.11.8-0+deb13u1
    librte-sched25 24.11.8-0+deb13u1
    librte-telemetry25 24.11.8-0+deb13u1
    libstdc++6 14.2.0-19
    libxdp1 1.5.4-1
    libxxhash0 0.8.3-2
    libyaml-0-2 0.2.5-2
    suricata 1:7.0.10-1+deb13u4
    wireguard-tools 1.0.20210914-3

# Build 11 | Optional LAN services and destination aliases

## Changes and checks

New optional LAN DHCPv4, address reservations, DNS forwarding, a live lease view and named IPv4 firewall destination sets. Service configuration is validated before the generated policy is installed. The LAN daemon runs under a distinct UID after startup. Dynamic lease data is volatile. No migration is required for Build 9 settings. Test only on isolated networks.

- Local checks passed with python3 -m unittest test_router test_console (12 tests), python3 -I scripts/test_engineering.py (3 tests), bash -n build.sh and python3 -m py_compile on appliance Python files.
- Verified the package header, digest and Ed25519 lab signature and inspected the ISO UEFI boot catalog. Installed the ISO on a disposable VirtIO disk under QEMU q35 and OVMF with software emulation. Disk readback passed. The kernel, initramfs, seven appliance source files and dnsmasq executable extracted from disk matched the build inputs.
- An installed Build 9 guest rejected a bad administrator login. The pinned HTTPS upgrade endpoint accepted the signed Build 11 package. Booted trial slot B, logged in using the existing password and confirmed KEEP. The full Build 11 to 12 smoke suite was not run.
- An early Build 11 VM trial with a separate BusyBox LAN peer returned the configured reservation, resolved gateway.home.arpa, listed the lease, and rolled back to disabled services. The final image additionally suppresses daemon output, rejects router MAC reservations and enables DNS rebinding protection.

- On the final packaged kernel and initramfs, Chromium configured WAN, LAN, a standby link, static route, forwarding policy, an alias, NAT, DNS, a DHCP pool and a reservation. The authenticated API confirmed the saved configuration. All ten tabs fit a 390 px viewport. Verified rollback of reordered rules. During an earlier run a background refresh coincided with Keep changes. The UI requested a retry and the trial remained unconfirmed. The rerun allowed retries. Maintainer follow-up should queue manual actions during refresh.
- On isolated WAN and LAN peers, the reserved MAC received 172.20.10.2 via DHCP. The API reported the lease. The LAN peer resolved gateway.home.arpa. A first lookup of upstream.test returned REFUSED. A subsequent explicit A lookup for fixture.example.org returned the expected synthetic address and the upstream peer recorded the request from the router WAN. The first refusal remains unexplained. Do not extrapolate to mixed record types or general resolver reliability. The WAN peer could not resolve through the WAN address. Verified outbound HTTP, inbound port forwarding and timeout of TCP 8888 matched by the destination alias deny rule.
- The peer harness needed a working loopback interface for the simulated upstream self-test and separate writable VM disks for concurrent retries. Dynamic pool allocation without reservations, automatic service restart and negative WAN DHCP tests were not covered.

## Additional runtime inputs

Pinned archive hashes are recorded in inputs.sha256. The installer includes the package copyright files. The Debian dnsmasq executable and its linked dependencies are included without a running systemd or D-Bus service.

    dnsmasq-base 2.91-1+deb13u2
    libdbus-1-3 1.16.2-2
    libhogweed6t64 3.10.1-1
    libidn2-0 2.3.8-2
    libnetfilter-conntrack3 1.1.0-1
    libnettle8t64 3.10.1-1
    libnfnetlink0 1.0.2-3
    libunistring5 1.3-2
    libsystemd0 257.13-1~deb13u1

## Outstanding production blockers

The [Debian security tracker](https://security-tracker.debian.org/tracker/source-package/dnsmasq) reports open trixie issues. DNS and DHCP are opt-in and the firewall limits the listeners to LAN, but exposed DNS paths still need review. No advisory is waived. Maintainer follow-up requires reviewing updated packages and retesting before any production release. Full CI, SAST, dependency and secrets scans, performance, independent review, physical hardware, DNS over TCP, lease conflicts after reboot and service crash recovery remain unverified. The ISO is unsigned. The upgrade uses a laboratory signing key. No production installation or release to main.

## Artifact hashes

    ea306100fbf9fc1891c8b936e6e3d5f6a576c997afbb5959bb11b8cbd60cfd26  pr0tect-11.p0u
    902c3b2eecb1fc9c6280165cfc934c0678c46bd448c81ca6ba1088c291d4536c  pr0tect-os-11.iso

# Build 9 | Management and multi-WAN lab

## Build and installation

- Debian 13 amd64, QEMU q35 with OVMF and software emulation. The installer booted as a UEFI optical image and wrote a disposable 1 GiB VirtIO Block disk. Installer readback passed. The installed kernel and initramfs matched the Build 9 package byte for byte. The six application files in the initramfs matched the local source.
- Verified the package header, sizes, payload digest and Ed25519 signature. Public key fingerprint (SHA-256 of DER) e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31. Lab key only. The ISO is unsigned.
- Installed Build 7 in slot A on a separate disposable disk. Enrolled an administrator and checked rejection of an invalid password. Uploaded the signed Build 9 package to the authenticated HTTPS endpoint with a pinned certificate. Booted into trial slot B, signed in with the existing password and confirmed KEEP.
- Ran python3 -m unittest test_router test_console with nine passing tests including management placement, invalid route and interface rejection, application of per-WAN rules, and gateway selection.

## Network tests

The VM ran the bundle kernel and initramfs with four VirtIO NICs. Tests used isolated QEMU connections. With management on shared LAN eth0, applied and confirmed the preferred and standby links, outbound policy and a static route. Three missed ARP probes to 192.168.44.1 led to a default route via 10.44.0.2. After bringing up a separate gateway peer the default returned to 192.168.44.1. The management API remained reachable and the route to 192.168.89.0/24 stayed on eth3 throughout.

The upgraded guest opened management on eth2.30. A separate peer on VLAN 30 reached the listener at 10.30.0.1:8443 over TLS 1.3. This handshake used the automatically generated self-signed certificate. The test did not authenticate on the VLAN or test a physical switch.

On a copy of the fresh installation, launched the packaged kernel and initramfs directly and used Chromium to configure a primary and backup WAN, LAN, static route, firewall rules and port mapping over a dedicated management interface. Verified the committed state via API and checked all eight tabs at 390 px width. Reordered the rules and verified manual rollback. A separate LAN peer fetched the WAN test site through outbound masquerade. The WAN peer fetched the LAN site over TCP 8080 mapped to port 80. A LAN request to the test listener on denied TCP port 8888 timed out as expected.

## Limits

No physical hardware test, upstream transit failure detection, weighted load balancing, session continuity, production signing or performance validation. Two WANs were exercised in a VM. The four-WAN limit was not exercised end to end. The Build 9 to 10 smoke suite was updated but not run. No production network or live customer traffic was used.

## Build 9 artifacts

    a153773b0ff716c2305732571a1614c1332bf712ff079a06a1857e496703549a  pr0tect-os-9.iso
    c8a3bd27991c44e3765040e9befe3e3f0cc7a060211519c6320bed71e0b49082  pr0tect-9.p0u

# Build 7 | IPv4 routing, console and multi-platform installer

The installer and signed package both use the build 7 kernel and initramfs. The kernel and userland are derived from the same Debian trixie package inputs as build 3. No production signing or physical-hardware approval.

## Artifact hashes

    a87495fcbdb2cea190ca59df3fbcd668163cfa801d6e10f1d6b839615e7960a0  pr0tect-os-7.iso
    6f5d31318ebe6f98e432242a207db9a3b113833df255962cfb659d3734727782  pr0tect-7.p0u
    2ebece8fa409dfd6141772d6ade2a8cf553930a354fc47df099fb2616393896d  pr0tect-8.p0u

## Observed results

- QEMU TCG, Q35 and OVMF, 1 GiB disposable drives. Installed via optical ISO to VirtIO Block and via an emulated USB stick to NVMe. Both reached readback verification and shut down. The installed NVMe image reached password enrollment, stored the password verifier and prompted for login. Its later emulated login test was interrupted. Optional Hyper-V modules logged unavailable on QEMU. No claim of Hyper-V support.
- Console enrollment and incorrect-password denial, successful login and trial confirmation were observed with VirtIO. The original build 3 maintenance page accepted the signed build 7 .p0u in Chromium. One trial run was interrupted and a later Chromium repeat crashed. A separate clean build 3 disk completed the full upgrade via the pinned HTTPS endpoint with no manual changes to the boot record. Observed signature verification, trial restart to build 7 slot B, initial password enrollment, wrong password denial, valid login, KEEP confirmation and clean power-off.
- Linux kernel packet path tested using three isolated VMs. Router management used eth0 (10.0.2.15/24). WAN eth1 was 192.168.44.2/24 with a 192.168.44.1 HTTP peer. LAN eth2 was 172.20.10.1/24 with a 172.20.10.2 HTTP peer. Two independent loopback-only QEMU socket links connected the peers. The WAN peer had no route to the LAN.
- Applied a deny for TCP port 8888 ahead of a broader TCP permit. LAN HTTP returned the WAN server marker. A WAN request to port 8080 returned the LAN port 80 server marker. An earlier short-timeout inbound probe did time out once. The repeat with longer waits showed both the expected marker and positive DNAT counter. nftables recorded masquerade and six drop packets for the denied test. This tests the specific flows only.
- Chromium exercised build 7 over HTTPS, including all six navigation views at a 390px viewport, configuration of addresses, NAT and firewall rules, review, applying and confirming an active configuration and rolling back an edit. The successful browser pass used the packaged kernel and initramfs on a disposable image. No public service or production firewall involved.
- Six isolated unit tests passed with python3 -m unittest test_console test_router. They cover password setup and retries, damaged verifier handling, rule validation and ordering, NAT rendering, stale revisions and expired confirmation. The combined smoke.py is intended for later repeat testing and was not run as one continuous suite.
- An earlier combined timeout test lost its VM connection. An isolated repeat committed routing, disabled it as an unconfirmed change and polled until expiration. After 120 seconds the prior configuration and active forwarding were restored.
- Cold restart of the same disposable disk with the packaged kernel and initramfs retained the local password and policy. Observed active routing, the restored WAN default route, and return to the login prompt on logout.
- Build 8 is an optional update fixture. Its signature, header, lengths and digest were verified offline. The tested upgrade from a prior lab image targeted build 7.

## Remaining gates

Physical device and Proxmox validation, hardware failure and power-interruption testing, key custody, verified boot, independent security review, performance characterization, long-duration testing and other roadmap features remain open. Only use isolated networks.

---

# Installation and update evidence

Lab only. Debian trixie 13.8 distribution index, kernel 6.12.117+deb13-amd64. See inputs.sha256 for the downloaded build/test package inventory, including optional tools. This records inputs and is not a complete runtime SBOM. No private keys are included.

| Artifact | SHA-256 |
| --- | --- |
| pr0tect-setup.iso | 9c1f92b1de3cf201e0e9170744c37b73bd52a655b8bacbc9da836fe147a10737 |
| pr0tect-2.p0u | cc5901ceae132c55760a0c5ae274812bf79f687d2d1ad20109ed8d7d624754d6 |
| Test verification key, DER SPKI | e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31 |

## Observed in isolated QEMU TCG

- Q35, 1536 MiB, OVMF, VirtIO Block 1 GiB, serial, restricted user networking and a loopback port forward.
- Booted the installer from the virtual optical drive. Confirmed a new disk from the console. Installer reread and verified the written image. Booted that disk without the ISO on build 1.
- Console-selected private interface, matched the temporary certificate fingerprint and authenticated to the HTTPS page. Used an HTTP client to submit the same binary and headers as the page. Verified signed build 2 upload, reboot and trial start.
- Declined a trial and observed build 1 on the next boot in a separate VM. Confirmed invalid credentials return 401, missing CSRF token returns 403, invalid signature returns 400 and same-version upload returns 400. Rejection left build 1 available.
- These checks ran as separate VM scenarios. The combined smoke.py consolidates them for future regression testing.
- On the clean installation, confirmed KEEP at the serial console. After power-off and a fresh boot the console reported build 2, slot B, stable B.

## Remaining gates

Physical and Proxmox testing, browser interaction, interrupted disk writes, recovery after unbootable kernel or damaged EFI, Secure Boot and verified root, key lifecycle, security update tracking, independent review, release signing, persistent appliance configuration and actual inline firewall services are pending. No production or field credit.

## Build 3 · host firewall

New artifacts built from the same Debian 13.8 index with nftables dependencies recorded in inputs.sha256. The standalone installer and the maintenance update use the same kernel and initramfs. The ISO includes a bootloader. The signed .p0u updates leave the installed EFI loader in place.

    53fa1f66558836ae9f6a0fe3d4f0de35c75d333393861850eb980686c828bf09  pr0tect-os-3.iso
    be62f7f9a488b4522f524417c5adf697ba149bc69cbed3dab57b04a029f2f996  pr0tect-3.p0u
    89beb40b0079bf02b7608c53c1fbf38ca25f3aedc4dfc32090851349010327ba  pr0tect-4.p0u

QEMU q35 with OVMF, a 1 GiB VirtIO Block disk, serial console and restricted user networking. Fresh installation passed readback verification. On a separate copy of an existing build 2 VM, exercised a certificate-pinned authenticated HTTPS update to build 3 and confirmed the trial boot from slot A. Console option 5 displayed the input, forward and output chains with drop policies. Synthetic preview tests passed (three cases). This is a management-plane policy only. No inline traffic or throughput claims.

After the fresh installation, booted from disk without the ISO, verified all three policies, retrieved the HTTPS page, uploaded signed test build 4 via HTTP client and committed the trial in slot B. No graphical browser or physical hardware testing.
