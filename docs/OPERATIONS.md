# pr0tect gateway installation and operations

See [Network traffic coverage](BETA31.md) for inspections by route and [Known exploits](BETA32.md) for network vector filters. No software inventory is required.

See [Customers and HTTP scan rules](BETA23.md) for organization access and dashboard counts. See the [beta.20 menu guide](BETA20.md) for current tool locations. In older versions **Updates** is called **Software updates**.

> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

[Inbound WAF, private TCP, UDP DNS, metrics and automatic certificate renewal](PROTECTION.md)

Use this guide for the standalone systemd service on the `main` branch. The [separate pilot evidence](PILOT_OPERATIONS.md) describes lab experiments. Public production approval, load validation and independent release signing are still pending. Start with one noncritical service and a restricted test source.

[Install or upgrade](TEST_INSTALL.md) · [Listener field reference](LIVE_SERVICES.md) · [Firewall](#configure-the-firewall) · [Backups](#back-up-and-restore) · [Troubleshooting](#troubleshooting)

## Plan the network

Use a dedicated Ubuntu Server 24.04 VM with a stable private IPv4 address, systemd, sudo, curl, working DNS, accurate time and an administrative console. No desktop or Docker is needed. Use a separate network segment for the VM so the firewall can control both incoming and outgoing connections. The application binds management and listener ports to the same VM address. The management interface must be filtered independently.

| Name used below | Set this to |
|---|---|
| ADMIN | Trusted administration VLAN or VPN addresses |
| TEST | A single permitted test client's source address as seen by the firewall |
| VIP | Public address on your firewall, or an internal virtual IP for private access |
| GATEWAY | Stable private address of the pr0tect VM in the DMZ |
| ORIGIN | Separate private address of the existing TLS server |
| NAME | DNS name used by clients, such as `portal.example.com` |

For a private application use VPN or an internal VIP and skip the WAN rule entirely. For an internet-facing application, test the complete path with a restricted source before considering wider access. A port forward alone provides no application protection.

## Install and sign in

1. Record the existing DNS, NAT, firewall rules and certificate configuration. Export a firewall backup. Keep console access available. If upgrading, take a VM backup and arrange a maintenance window. The service will restart and active connections will close.
2. On Ubuntu, run `ip -br -4 address` and `timedatectl status`. Verify the management address and synchronized time. On a minimal VM install prerequisites with `sudo apt-get update && sudo apt-get install -y curl ca-certificates`.
3. Open the [pinned installer instructions](TEST_INSTALL.md). Run **one** command in an interactive VM terminal. Choose the existing installation command for an installed service or fresh install for a new VM. The installer checks package hashes and installs Git if missing. A service account owns the application data.
4. Compare the browser certificate fingerprint with the installer output before entering credentials. On first setup open the whole private link in a fresh window within one hour. Create a username, unique password and authenticator entry. Confirm the first code. A later repair preserves enrolled users. Never share the link, QR image, journal codes or private keys.
5. Bookmark `https://GATEWAY:8787/` using the actual address. Open **Admin security**. Restrict allowed management sources to ADMIN, then test a second session before closing the first. Admin GeoIP does not control client traffic. Confirm `sudo systemctl is-enabled pr0tect` and `sudo systemctl is-active pr0tect`.
6. Verify **Services** shows your real listeners or zero services. The old Atlas monitors are not converted into routes. If you see fictional traffic, check the running build and open a fresh browser window.

## Configure the firewall

Create aliases for the networks and hosts above. Enable logging on the new rules during validation. Apply rules on the interface where traffic enters the firewall. Order specific permits before broader denies. Keep existing return traffic stateful.

| Incoming zone | Source | Destination | Action |
|---|---|---|---|
| Admin or VPN | ADMIN | GATEWAY TCP 8787 | Permit management. Restrict SSH separately to administrators if used |
| WAN or untrusted | Any | GATEWAY TCP 8787 and 22 | Deny. No management NAT or exposed-host mode |
| WAN, optional | TEST | VIP TCP 443 | Destination NAT to GATEWAY TCP 8443 with corresponding filtered permit |
| DMZ | GATEWAY | ORIGIN TCP 443 | Permit the configured TLS port only |
| DMZ | GATEWAY | Approved resolvers and time servers | Permit DNS TCP/UDP 53 and NTP UDP 123 as required |
| DMZ | GATEWAY | Approved package repositories and GitHub | Permit update egress. Match the package mirror scheme used by Ubuntu |
| DMZ | GATEWAY | Other inside hosts | Deny by default after required exceptions |
| Origin host or routed server VLAN | GATEWAY | ORIGIN TCP 443 | Permit the gateway. Remove direct client paths after successful validation |

For Git and application packages allow outbound HTTPS to github.com, raw.githubusercontent.com, codeload.github.com, pypi.org and files.pythonhosted.org. api.github.com is a fallback for update checks. No GitHub credential is required. Git checks honor the HTTPS proxy and no-proxy settings of the systemd service. A proxy in your interactive shell alone does not configure the service. The installer also needs direct access or separately configured network egress for package downloads. Use host-aware outbound policy where available. Do not hardcode CDN IPs.

**OPNsense** — In Firewall → NAT, open Destination NAT or Port Forward depending on version. Add a TCP rule on WAN with source TEST, source port any, destination VIP and destination port 443. Set the redirect address to GATEWAY and port 8443. Use an associated filter rule where available or create a matching inbound permit manually. Inspect the resulting interface rule and counters. [OPNsense NAT documentation](https://docs.opnsense.org/manual/nat.html)

**pfSense** — In Firewall → NAT → Port Forward add the same WAN TCP mapping. Select the associated filter rule option. Check Firewall → Rules → WAN for TEST to the translated destination GATEWAY port 8443. Save and apply. [pfSense port forward documentation](https://docs.netgate.com/pfsense/en/latest/nat/port-forwards.html)

Use destination NAT without source translation so individual client policies and connection limits work. Route return traffic through the same firewall. Avoid overlapping forwards and existing 1:1 NAT rules that expose the origin. Do not open UDP 443. This gateway does not implement QUIC. Remove alternate IPv6 routes and AAAA records that bypass the gateway. Internal clients using normal HTTPS on 443 need an internal VIP translating 443 to 8443, or must explicitly use the listener port. DNS alone cannot translate a port.

## Create the first application

1. Open **Protection → Add service**. Use an ID such as `portal`, protocol HTTPS, NAME as client DNS, and 8443 as the VM listener. The [development preview](DEVELOPMENT_GATEWAY.md) supports multiple domains on one shared HTTPS listener behind a single NAT mapping.
2. Enter ORIGIN as a private IPv4 address and 443 as its TLS port. Enter the DNS name covered by the origin certificate. The gateway uses that name for upstream TLS and sends NAME as the HTTP Host. Configure the origin site binding accordingly. Use an anonymous safe health path such as `/health` returning 200. The test accepts 2xx and 3xx without following redirects.
3. Allow TEST or a narrow client CIDR. The deny list overrides the allow list. Start with GET and HEAD for a read-only site. Add POST or other methods only when required. Choose a per-client connection limit based on the application's actual behavior.
4. If the origin uses a private issuer supply its public CA bundle. For client-facing TLS supply a PEM chain with the leaf first and a matching unencrypted key. Transfer keys only over a verified management connection. Blank listener fields on a new service generate a 90-day self-signed certificate for private trials.
5. Select **Test origin & review**. Verify the host, address, TLS identity, methods, limits and fingerprint. Select **Enable protection** within three minutes. This repeats the test, opens the port and saves the listener. Open **Firewall & setup** to see the actual route.
6. For non-HTTP services choose TLS relay only when the client begins TLS immediately and supplies SNI. The test verifies the TLS handshake. Test the actual protocol separately. Relay mode decrypts then re-encrypts without inspecting application messages.

## Prove traffic is protected

From TEST use the real hostname and an address override before changing public DNS. Replace the example values. For the private self-signed option, download the listener certificate, verify the SHA-256 fingerprint against the review screen, and add `--cacert ./listener.pem` to curl. Keep TLS verification enabled.

```bash
name=portal.example.com
read -rp 'Firewall VIP address: ' vip
curl --resolve "$name:443:$vip" --max-time 15 --show-error -i "https://$name/health"
```

Compare the expected response, certificate, NAT rule counters and origin logs. Refresh **Services** and verify the forwarded count increased. From a second authorized test client excluded by the gateway allowlist but permitted by the test firewall rule, confirm the connection is blocked, the blocked counter increases and no request reaches the origin. If the firewall rejects it first, only the firewall counter should change. Test login, redirects, uploads and downloads. Confirm that untrusted sources cannot access 8787.

Switch clients only after those checks pass. Remove old direct origin forwarding and restrict the origin host firewall to the gateway. Verify an external client cannot bypass it. If the old public VIP is unchanged, a NAT change may be sufficient. Test client access again after a scheduled VM restart. A listening indicator alone does not prove end-to-end health.

## Day-to-day administration

- **Refresh** reads in-memory counters. **Test origin** checks current upstream access independently of inbound NAT. Counters reset on listener recreation or process restart. They are not a durable audit log.
- **Traffic log** shows recent client decisions. [Investigate traffic](PROTECTION.md#investigate-traffic) and apply changes in **WAF & policies** without stopping the service. **Admin history** lists recent operator actions.
- **Stop** disconnects existing clients and prevents restart of that listener. **Edit** on a stopped listener lets you change client policy and replace certificates. Blank file fields retain existing material. Review and re-enable, then verify externally. **Remove** deletes a stopped service configuration and its stored key.
- Schedule certificate expiry reminders outside the app. Use [Certbot enrollment](PROTECTION.md#automatic-renewal-for-listener-certificates) for automatic listener renewal. The management certificate is separate from listener certificates. Inspect it with `sudo openssl x509 -in /etc/pr0tect/dashboard.crt -noout -dates -fingerprint -sha256`. Preserve a matching address SAN, ownership root:pr0tect and mode 0640 when replacing the management certificate and key. Restart and verify the fingerprint from the console.
- Use [account recovery and security settings](TEST_INSTALL.md#lost-access-to-an-existing-account) for lost MFA, operator enrollment and local GeoIP data. All enrolled operators are administrators. Management is default-open to reachable clients until restricted.
- **Updates → Check GitHub** verifies ancestry over Git HTTPS. Follow the [upgrade instructions](TEST_INSTALL.md#github-software-updates) for your installed build. Plan for disconnected clients, then check the selected build, restored listeners and an allowed and denied request. Updates trust the development branch and lack independent signatures.

## Back up and restore

Store backups in a protected encrypted location. They include passwords in hashed form, MFA secrets and private keys. A restorable VM backup is preferable. For a consistent file backup during a maintenance window, run the following on the VM. The application is unavailable while copying.

```bash
sudo bash -eu <<'BACKUP'
umask 077
archive="/root/pr0tect-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
test ! -e "$archive"
systemctl stop pr0tect
trap 'systemctl start pr0tect' EXIT
cd /
files=(etc/pr0tect var/lib/pr0tect/listeners var/lib/pr0tect/operators.sqlite* etc/systemd/system/pr0tect.service usr/local/sbin/pr0tect-admin)
if test -f var/lib/pr0tect/security.json; then files+=(var/lib/pr0tect/security.json); fi
tar -czf "$archive" "${files[@]}"
tar -tzf "$archive" >/dev/null
sha256sum "$archive"
BACKUP
sudo systemctl is-active pr0tect
```

Record the running installation revision separately. Move the backup and checksum to encrypted off-host storage. Test restoration on an isolated VM with the same private address, never concurrently on the same network. Install the matching trusted build first to recreate the service account and runtime. Stop the service, preserve the destination state, verify the backup checksum and inspect the archive member list. Restore only the known configuration and data into their original paths. Ensure the service user owns its private data, listener files are 0600, the listener directory is 0700 and the management TLS files are root:pr0tect 0640. Retain the matching installer's service unit and admin tool. Start the service with network access restricted. Verify MFA, saved listener status, origin identity, allow and deny tests, then plan cutover. Never restore stale administrator access without checking revocations.

## Troubleshooting

| Symptom | Check |
|---|---|
| Admin UI unreachable | Verify VM address, private route, TCP 8787 filter and listener with `sudo ss -lntp`. Check `sudo systemctl status pr0tect --no-pager` |
| Login instead of setup | Existing accounts keep MFA. For a new install use the entire private setup link. A repair replaces expired links only when no account exists |
| Origin TLS error | Verify origin port, DNS SAN, validity dates, VM time and issuer chain. Do not bypass certificate verification |
| Origin test passes but client fails | Check external DNS, SNI, firewall counters, port translation, VM host filtering, return routing and client source address |
| HTTP 403 or 421 | Check allowed networks, method, request path, connection rate and Host header. An origin can also return 403 |
| HTTP 502 | Check upstream availability, certificate validity, protocol, response size and timeout. Look at origin logs |
| GitHub rate limit | Verify `/usr/bin/git` and HTTPS access to github.com. A cached manifest alone cannot approve an upgrade |
| Failed update | Inspect the selected build before retrying. Use Review rollback if offered, confirm and restart. Otherwise reinstall a known matching pinned build. Code rollback does not restore data |
| Failed cutover | Restore the previous approved safe network route or keep access closed. Do not expose a vulnerable origin to recover availability |

Check recent events locally with `sudo journalctl -u pr0tect -n 40 --no-pager`. Do not publish this output because update codes may be present. Review [protocol and size limits](LIVE_SERVICES.md#operations-and-limits) before onboarding additional services. This gateway does not replace application patching, authentication, DDoS protection or a comprehensive application firewall.

## Service operations

For the managed gateway use [day-to-day administration](#day-to-day-administration). Roadmap references to signed operation evidence apply to the [isolated operations exercise](PILOT_OPERATIONS.md#service-operations).

## Failure behavior

If WAF initialization fails the managed process cannot start. Failed request inspection prevents forwarding. An unavailable origin does not cause a bypass. Keep an independent console available and follow [troubleshooting](#troubleshooting). [Lab failure cases](PILOT_OPERATIONS.md#failure-behavior) are separate.

## Capacity preflight

Test the intended client concurrency, body sizes and latency with the actual VM and rule packages. Verify memory, CPU, refusals and worker recovery before increasing exposure. [Isolated capacity evidence](PILOT_OPERATIONS.md#capacity-preflight) does not establish live throughput.

## Backup and recovery

Follow [managed backup and restore](#back-up-and-restore). Include Certbot credentials and renewal configuration in encrypted backups when enrolled. The [lab recovery exercise](PILOT_OPERATIONS.md#backup-and-recovery) covers the independent test workspace.

## Build review

Use the checksum-pinned installer and compare the live build identifier. The [independent review procedure](PILOT_OPERATIONS.md#build-review) still applies before a production release.
