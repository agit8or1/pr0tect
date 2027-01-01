# Build 31 · VPN lab guide

Install on a clean disposable VM. Keep the console open. This development image reuses the verified Build 30 kernel, bootloaders, offline feeds and lab update trust root. It adds OpenVPN and its pinned libraries, IPsec kernel transforms, a fixed-peer supervisor, VPN wizards and packet tests. No supported in-place upgrade or RC designation.

## Before connecting

Assign WAN and LAN on console 9. Open private management on 3, verify the displayed fingerprint and sign in with the console administrator password. Choose Initial setup. Each wizard copies values to a draft. Use Review changes, inspect the generated rules and test before keeping the trial. Keep a separate private administration path. Disabling a profile requires removing rules that reference its zone.

## WireGuard

1. Generate the peer key pair on the remote device and keep its private key there.
2. In the WireGuard wizard use 172.18.3.1/24 and UDP 51820. Paste only the remote public key. Enter 172.18.3.2 without a prefix for the peer. Repeat with unique addresses for additional peers.
3. Apply, then copy the displayed router public key to the remote. Configure the remote endpoint as the WAN address and port, its own address as 172.18.3.2/32 and AllowedIPs for the router tunnel IP and only required destinations.
4. Initiate traffic from the remote. Check latest handshake, RX and TX. The firewall zone is VPN. Delete the peer to revoke it.

## OpenVPN

1. Use one directly reachable fixed WAN peer per side. Both use UDP 1194, without port translation. Use console 17 then 1 on each appliance. Exchange SHA-256 fingerprints over an authenticated channel. Record certificate expiration.
2. Choose OpenVPN wizard on both sides. Select server on A and client on B. Enter the opposite WAN address and opposite certificate fingerprint. Use 172.18.1.1/30 on A and 172.18.1.2/30 on B.
3. Check clocks, review and apply on both. Use OVPN for rules. The profile uses pinned TLS certificates, TLS 1.3 minimum and AES-256-GCM. Certificate lifetime is 365 days. Automatic renewal and multi-user remote access are outside this build.

## IPsec / IKEv2

1. Generate a unique 32-byte random key on a trusted administration machine using `openssl rand -hex 32`. Use console 17 then 2 to set the same 64 hex digits on each side. Never put the key in a web form or support ticket. Key changes take effect on reapply or restart and are independent of network rollback.
2. Use the IPsec wizard. Enter the other WAN address. Use 172.18.2.1/30 and 172.18.2.2/30. These tunnel addresses also identify the peers. Allow UDP 500 and 4500 and ESP between the WAN hosts.
3. Apply and use IPSEC for rules. IKE uses AES-256-GCM, PRF SHA-256 and ECP256. The route-based XFRM device uses interface ID 31. Selectors cover IPv4, while device routes and policy restrict traffic to the point-to-point profile.

## Access and recovery

A running process does not prove connectivity. Test from a peer with diagnostics. Send an echo to the opposite tunnel address and check counters. In Firewall, permit only an intended peer /32 to a specific LAN service and test both an allowed and a denied destination. Example for a WireGuard client: VPN to LAN, source 172.18.3.2/32, destination 192.168.3.10/32, TCP 443. The LAN host must route replies through the appliance. The two fixed-peer profiles do not advertise remote LANs or implement arbitrary site-to-site subnet routing, multi-WAN, roaming or a client pool.

If blocked, check endpoint addresses, role, certificate pin, key, and the route back. Check Security for WAN blacklist events before changing rules. Observe counts matching packets. Block drops matching packets before VPN exceptions. Keep console access and allow a failed trial to roll back. Credentials live on the boot volume. Protect the disk and backups. A reinstall requires fresh credentials.

## Evidence and limits

In a disposable guest, packet_lab.py ran with iproute2 first, a test veth module, /var/run linked to /run and module loading locked after discovery. Two separate network namespaces applied router.policy to the actual engines. Each tunnel passed baseline and observe probes, dropped inbound and outbound blocked probes, and recovered after clearing the list. This is 18 checks. The WireGuard initiating endpoint is set by the test peer. These are ICMP checks on the tunnel interfaces. These 18 ICMP checks were supplemented by the routed TCP regressions below. Key rotation, long-running rekeys, failure recovery, external client interoperability and production deployment remain unqualified. Browser tests use a stub API.

## Verified Build 31 development installer

- Size: 455,661,568 bytes; SHA-256 `7576d02bfa0e174c3747e592148fbfbdcbd172131ac418a2c4acd9a2976f4654`.
- Fresh QEMU legacy-BIOS install verified its disk payload. Booted the installed disk, enrolled and signed in with its administrator account, and generated an OpenVPN certificate through console 17.
- 17 local Python unit tests and six browser regressions passed. The isolated guest produced 18 successful VPN policy checks. Reassembly from verified Build 30 media yielded the identical SHA-256.
- Fresh UEFI (OVMF, Secure Boot off) installation of the exact ISO completed successfully. The installer verified its disk payload, the installed disk booted independently, administrator enrollment/login worked and console 17 generated an OpenVPN certificate.
- The isolated routed_lab.py guest test ran the same appliance kernel and policy/engine code. Each VPN peer reached a real TCP listener on LAN port 8080, while a second listener on port 8081 was unreachable via the tunnel. All six routed TCP decisions passed (two per protocol), in addition to the 18 tunnel ICMP/blacklist checks. The test uses isolated network namespaces and a simulated peer with a test-only output exception; it is not an external-client or full installed-appliance interoperability test.
- GitHub reconstructed the verified ISO bit-for-bit and uploaded the actual ISO plus SHA-256 list in a ZIP [workflow artifact](https://github.com/agit8or1/pr0tect/actions/runs/52999266631/artifacts/18344450651). Authentication is required; the archive expires January 30, 2027.
- Secure Boot, independent security review, production signing and release CI remain outstanding. Build 31 is a lab image only.

- A disposable QEMU boot of the exact embedded Build 31 disk payload (SHA-256 `a421d94b508fa5f9e13cd9beca34f877c7bf29a6cb3820195465eed5016ada67`) detected its single VirtIO NIC, accepted the guided static private management configuration, and started HTTPS. With the certificate fingerprint from the console verified at every connection, the HTTPS test rejected unauthenticated and wrong-password requests, accepted the enrolled admin password, refused an API request without its CSRF token, and returned live state via the authenticated API. The current login is HTTP Basic authentication, not a dedicated sign-in page. Chromium also opened the real authenticated guest dashboard, received live state from the appliance, navigated to Interfaces, and displayed the detected eth0 adapter without page errors. A repeat test initially stopped on an incomplete serial fingerprint match; correcting the harness to match all 32 bytes resolved it, and the full TLS plus browser sequence passed. This covers one NIC and static private management, not all network paths.
- The raw [pr0tect-os-31.iso GitHub artifact](https://github.com/agit8or1/pr0tect/actions/runs/52999867397/artifacts/18344103505) was uploaded without a ZIP after GitHub downloaded and re-verified the previous archive. GitHub reports the same exact size and ISO SHA-256. Sign-in required, expires March 31, 2027. Browser download was initiated but completion was not observable. Not a release attachment.
