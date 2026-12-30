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
