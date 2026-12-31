# Build 30 security work in progress — not part of the Build 29 binary

- Add manually reviewed WAN IPv4 ingress/egress IP blacklist in the
  Security settings. Off / observe / block, validated bounded CIDRs,
  atomic nft sets, rate-limited logging separate from unconditional drop,
  applied before ordinary policy including existing forwarding connections,
  DNS and VPN rules. DHCP and expressly opened source-pinned WAN recovery
  are exemptions. Preview and timed transaction rollback remain required.
- Show actual available VPN engines, WireGuard runtime state, public peer
  keys, latest handshakes and transfer counters. Never query private keys
  or wg dump. strongSwan packaging is not a working IPsec tunnel; OpenVPN
  is not yet bundled. Keep nonimplemented configuration disabled.
- Correct WAN-recovery dashboard status and disable its network mutation
  controls, which the Build 29 supervisor already denies.
- 66 source unit tests passed including the new blacklist validation and
  rule ordering checks. JavaScript syntax check passed. Still need live
  nftables compile and actual packet path enforcement, dashboard interaction
  regression, and a newly built/tested ISO before distributing Build 30.

Five local browser regressions also passed, including the new IP list
round-trip, actual-engine status presentation, and WAN recovery control
lockout. The browser uses stub API state; packet-path testing remains pending.
