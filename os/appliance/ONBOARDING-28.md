# Build 28 — onboarding lab checkpoint

This is a development checkpoint, not RC1 or production qualification. The ISO is 454,828,032 bytes; SHA-256 `6552aa87fbe92f5e4bb9039cfdadf0af7735395e38c9297fb221b3b40cc9b926`. It retains the expanded offline software and catalog of Build 27.

## Reproduced user-visible failures fixed

- A one-NIC system no longer dead-ends in the routing assignment wizard. Option 9 saves a MAC-bound static private management profile; option 3 activates the bounded private HTTPS session. No WAN route, DHCP server, or forwarding is enabled in this mode. The profile and owner credential persist through reboot. The active HTTPS listener is deliberately console-initiated and time-limited.
- The console inventory discovers physical Ethernet NICs from sysfs rather than assuming eth-number names. It distinguishes administrative-down from missing carrier; enumerates PCI network controllers and bound drivers (including controllers without network interfaces), disks, CPU and memory; displays available IPv4 addresses.
- The compact numbered menu is sorted across rows. The default /24 can be overridden with CIDR or a dotted mask.
- The owner HTTP Basic authentication checks the existing salted 600,000-round PBKDF2 verifier without printing or storing the plaintext. TLS fingerprint pinning, restricted listener scope, timeout, authorization and failed-auth limits remain. MFA-protected/delegated console sessions retain the explicit short-lived token to avoid bypassing MFA.
- Installer GRUB stages and byte-count progress for blank-disk scanning, media hashing, image writing and independent readback. The 83.7 MB installer initramfs no longer contains the 340 MB compressed disk image. Optical media search uses local variables so it cannot replace the selected target's identity.

## Verified as of this checkpoint

- 62 source tests passed, including new tests for one-NIC management persistence, MAC mismatch rejection and owner web credential validation.
- On QEMU/SeaBIOS, a disk extracted directly from the exact ISO matched the installer's expected SHA-256 `82432e17d139a71bfaf1abbf729d953c960d206b03f346ad8e7c1cb139deca31`. Booted this disk with one VirtIO NIC; hardware showed actual NIC/driver/controller/storage. Saved IPv4 /24, opened HTTPS, matched the TLS cert fingerprint, rejected incorrect password, accepted the enrolled owner password, and authenticated state confirmed the applied address, link carrier, single PCI NIC, no router configuration and forwarding off. Reboot and repeat HTTPS authentication both passed. This verifies the installed payload, not the unattended installer.
- One BIOS full-ISO write attempt was interrupted by an external QEMU SIGKILL (not a pass or a diagnosed appliance error). A second sequential run was ended by the harness timeout at 77% (four minutes after write start); a longer-timeout test is in progress. Neither is a pass. The exact candidate is being staged as a non-public native draft; this is not release promotion.
- No claim of bare-metal, Proxmox host configuration, all drivers, Secure Boot, new UEFI installer-path qualification or complete multi-NIC/forwarding/IPS requalification. Authentication with an enrolled MFA account is explicitly not password-only.

## How to use

On an isolated trusted network, after enrolling admin, select **9**. With one adapter, select the displayed NIC and enter a management address. Choose Yes to save. Select **3** and use the displayed private HTTPS address; verify the certificate fingerprint before entering credentials. With two distinct NICs, the wizard prompts for WAN then LAN (select by ID, name or MAC), WAN DHCP or static, LAN static address, and optional LAN DHCP. The default deny firewall remains in effect.

The normal management session now selects the configured LAN automatically. Advanced independent/VLAN management selection needs a separately qualified explicit path; do not advertise this checkpoint as feature-complete.

## Console capture

Rendered directly from the actual serial output of the single-NIC test (not a VGA screenshot or a mockup):

![Build 28 console](../../docs/images/os/console-28.png)

[Exact native ISO staging workflow](https://github.com/agit8or1/pr0tect/actions/runs/52874062196).

## Mixed-adapter installed-disk verification
On the BIOS-installed Build 28 disk the QEMU VirtIO and Intel E1000 NICs were
detected with distinct driver and MAC details. An isolated Ethernet DHCP fixture
provided a verified lease and gateway. Both DHCP and subsequent static WAN
configuration were committed, actual interface IPv4 addresses validated through
the authenticated HTTPS API, and forwarding state verified. An initial QEMU
user-mode DHCP test did not yield a valid lease; the fallback retained private
LAN and disabled forwarding. Controlled DHCP success does not certify all
upstream DHCP implementations.

A real Proxmox tester reported HTTPS timeouts from a routed VPN: the management
profile only permits directly connected clients and lacks a return route.
Build 29 addresses this with an explicit gateway and trusted remote CIDRs.
