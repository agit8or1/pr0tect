# Management onboarding and sign-in — source development

This is an unreleased change based on the Build 30 appliance source, not a new
ISO or a claim that the existing Build 29/30 appliance has upgraded.

## Single-interface setup

1. On the appliance console, choose **9** (Guided network setup), match the
   interface by its MAC address, and enter a free private IPv4 address/prefix.
2. Leave the management gateway blank for local-subnet-only administration.
   For administration through a routed private network or VPN, enter the
   on-link router address. There is no remote-CIDR entry step. The automatic
   scope includes RFC1918 and shared CGNAT private VPN address space; public
   source addresses and WAN are not included. Enter keeps an existing gateway;
   `-` clears it. Review and confirm before saving.
3. Select **3** (Open web manager). Verify the displayed TLS certificate
   fingerprint before entering credentials. Navigate to the displayed HTTPS
   address on port 8443, while the console session is open.
4. A branded sign-in form appears. Enter the indicated username and the
   previously enrolled owner's password, or the temporary session token
   displayed after local MFA or delegated authentication. The token is not a
   six-digit authenticator code. Failed sign-in clears the secret field and
   displays a correction/retry message. The existing eight-attempt budget
   closes the session when exhausted.
5. Use **Help** and the question-mark controls beside settings. The help
   content works offline. The redesigned dashboard has grouped navigation, a mobile page picker, clearer connection status and a setup action that explains the single-adapter limitation. Unavailable traffic counters are labeled rather than presented as zero. Sign out to end the HTTPS session.

With a configured management gateway, the appliance installs management-only
return routes for off-link private ranges and allows HTTPS and rate-limited
diagnostic ping only on the chosen interface and destination IP. It does not
add a default route, enable routing or enable a DHCP server. When the session
closes, temporary routes and policy are removed. An existing manually scoped
profile is unchanged until the administrator explicitly saves the new setup.
Older appliance builds may reject the expanded profile on rollback; use local
console setup to restore a compatible profile.

For a later transition to routed WAN/LAN operation, overlapping private
management return routes are rejected rather than overriding the new interface
networks. Use the local console to configure the router if this occurs.
Ordinary configured LAN administration and the one-source temporary WAN
recovery path retain their existing scope. No public management authorization
is added.

## Troubleshooting

If ping or HTTPS is unreachable, keep option 3 open and first test from the
same subnet. Link carrier does not establish that the VM bridge/VLAN, free IP,
upstream route and ACL are correct. Check those before investigating remote
VPN source addresses. HTTPS can work even if an upstream firewall filters
ICMP. The management certificate is generated locally for the console session;
this change does not install a trusted certificate on clients.

## Security and evidence

The HTML form uses a separate login CSRF token, exact Host/Origin checks, bounded
form input, the existing verifier and failed-attempt budget. It issues a
rotated Secure, HttpOnly, SameSite=Strict host-only session cookie; the dashboard
CSRF token is not exposed until authentication succeeds. Logout revokes the
cookie and ends the session. Successful authentication does not override the
existing root-side role, network, update or recovery restrictions. Explicit
Basic credentials remain supported for existing scripted lab clients, but the
server no longer sends a Basic authentication challenge.

Local source regression tests exercise the generated route/rule policy, saved
profile, real loopback HTTPS handler, incorrect-password retry, cookie and
logout behavior, expiry, origin/CSRF rejection, read-only and attempt limits.
The Chromium login and wizard exercise is included in CI; the local executor
has no usable Chromium binary. The browser job also creates a short-lived
preview artifact showing the login and desktop/mobile dashboard, using only
a synthetic management-only appliance state. No Proxmox/QEMU boot, real routed traffic,
independent review, new media or production qualification is claimed by this
change. All new evidence uses synthetic fixtures.
