# Build 29 — routed private management and temporary WAN recovery (lab candidate)

In management-only mode, select option 9 (or 3 on first run), select a detected NIC,
and enter address/prefix. Leave the gateway blank for same-subnet management.
For an administrator arriving from a routed VPN, supply the on-link gateway
and the VPN source subnet or exact client /32 **as seen by the appliance**.
The console displays actual link state, allowed source network(s), and return
path; nftables permits HTTPS and scoped diagnostic echo only. No default route
or forwarding is enabled. The profile is persisted and checked against the NIC
MAC. Existing local-only profiles remain readable.

Option 15 allows a console-authenticated owner to open HTTPS on WAN for 60
minutes from a single explicitly selected IPv4. A one-NIC unconfigured machine
obtains a temporary DHCP lease; a configured router uses the existing WAN
address. No unrestricted WAN login, persistent rule, or forwarding is enabled
by recovery; it closes on session termination, timeout, or reboot. Network
changes and signed image uploads are disabled during WAN recovery; use local
console or private LAN for those operations. Regular private sessions retain
the enrolled administrator password, and MFA-enrolled accounts are still
locally MFA-gated. Use a trusted network; verify the printed TLS fingerprint.

64 source unit checks passed, including gateway validation, route/source overlap,
strict WAN source matching and rejection of broad input. Runtime acceptance
is a separate gate; this is not RC1 and not yet a public release.

## Runtime evidence (exact embedded disk from the verified ISO)
- Build 29 booted on legacy BIOS from the extracted, disposable system disk.
- Routed private management: static 192.168.22.37/24, gateway 192.168.22.1;
  virtual Ethernet gateway answered ARP; actual guest returned SYN-ACK through
  gateway MAC and HTTPS 200 to approved off-link 10.50.0.2/32. A different
  off-link client was denied. TLS fingerprint and enrolled password verified.
- Temporary WAN recovery: single VirtIO NIC obtained 192.0.2.15/24 and
  gateway via isolated DHCP DISCOVER/REQUEST exchange. Unapproved source
  denied. Authenticated API confirmed exact /32, forwarding off and
  approximately 3600-second initial session lifetime. Network apply was
  rejected; explicit logout removed the listener. The full 60-minute wall
  clock interval was not waited out. Configured-WAN mode and physical hardware
  remain to be qualified. No changes were made to the user's Proxmox VM.
- GitHub release attachment SHA-256:
  d02a665bb7c188583d9a31849a66d7eb0ea957846a9a600476e9a5e18e6c9693
  (454836224 bytes). GitHub Actions reconstructed, uploaded and re-downloaded
  the exact ISO and independently verified its hash. [Maintainer draft](https://github.com/agit8or1/pr0tect/releases/tag/untagged-ed38d7367f8740d29849).
- This test boots the ISO's exact embedded disk, not a new full installer
  write on both firmware modes. Build 28's legacy BIOS full installer
  write/readback was verified separately.
