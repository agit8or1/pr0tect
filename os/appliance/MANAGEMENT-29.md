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
