# Gateway protection and certificate operations

[Upgrade the gateway](TEST_INSTALL.md) · [Firewall and cutover](OPERATIONS.md) · [Wizard fields](LIVE_SERVICES.md)

## Confirm the running application

Sign in and look for **Live gateway** and the application revision next to the logo. A clean VM shows 0 listening, 0 forwarded, 0 blocked and 0 errors. Adding a service changes the listening count. The setup probe, **Test origin** and management visits do not change the traffic counters. A client or external monitor connecting to an enabled listener can generate traffic even before a public DNS change. Refresh to see current counts. The top counters reset after process restart or listener recreation. The hourly chart retains aggregate activity across restarts.

The managed service does not run the Atlas sample workspace. Use this read-only check on the VM to distinguish an older listener from the installed build. It prints only the managed revision or a diagnostic.

```bash
sudo bash -eu <<'CHECK'
address=$(cat /etc/pr0tect/address)
curl -qfsS --noproxy '*' --cacert /etc/pr0tect/dashboard.crt -D - -o /dev/null "https://$address:8787/" |
  tr -d '\r' | grep -i '^X-Pr0tect-Gateway:' || echo 'No managed build header. Check the installed version, access policy and service.'
CHECK
```

Older builds do not send that header. Use a fresh window after repair. If you used the alternate web-services branch, a repair checks its routes database before switching. Existing routes there require a separate migration. Do not delete the database to force an upgrade.

## Choose the right transport

| Wizard option | Origin test | Enforced controls | Limits |
|---|---|---|---|
| HTTPS | Authenticated TLS and an HTTP GET | Direct peer CIDRs, rate, method, framing, host, size, path and inbound ModSecurity with OWASP CRS | HTTP/1.1 only, no WebSockets, compressed request bodies or streaming |
| TLS relay | TLS certificate and handshake | Direct peer CIDRs, rate, concurrent sessions, idle and session timeouts | Immediate TLS with SNI. Terminates and re-encrypts. Does not inspect application messages |
| TCP pass-through | Opens and closes a TCP connection | Private peer CIDRs, rate and session limits | Raw bidirectional stream for private applications, including STARTTLS and mutual TLS. No added encryption or certificate checks |
| DNS over UDP | Sends an A query for the service name and checks the response | Private peer CIDRs, rate, bounded query and matching response validation | Origin UDP 53. One question, IN class, up to 1232 bytes, no zone transfers or general UDP forwarding |

For private TCP and DNS use only a trusted routed private network or VPN. Never forward these from WAN. Do not translate untrusted client sources into an allowed private range. An origin sees the gateway as its peer. For TCP, configure encryption and identity verification in the client and origin. For example, an internal mail client can connect to a private TCP listener with the actual mail hostname and negotiate STARTTLS directly with the server. Test negotiation and authentication with the intended client before cutover. A successful TCP connection alone proves neither.

For DNS use an internal VIP that translates UDP 53 to the chosen high port. Do not expose an open resolver. Allow only a DNS server you administer. The UDP listener handles A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV, SVCB and HTTPS queries. Where TCP fallback or other record types are required, keep a compatible resolver path. This listener is not a complete recursive resolver. Raw TCP and DNS do not require gateway certificate uploads.

## Inbound WAF

The systemd installer uses distribution packages for libModSecurity 3 and modsecurity-crs. Enable the Ubuntu package repositories providing those dependencies. Two isolated workers load the distribution setup and REQUEST rule files. Inspection runs before the upstream HTTPS connection. A denied request returns HTTP 403. If workers cannot inspect a request it is refused, typically with 503. Startup requires successful rule loading. The UI shows WAF blocks separately within the overall blocked count. No raw client payloads are stored by the inspection worker.

The distribution CRS settings determine the actual rule coverage and anomaly thresholds. Review false positives on your own application, including forms, file transfers and API clients. There is no response body inspection, per-application exclusion editor, automatic exploit-specific patching or universal detection guarantee. Apply distribution security updates under change control, restart the gateway to load new rules and repeat acceptance checks. A restart disconnects current clients.

```bash
dpkg-query -W 'libmodsecurity3*' modsecurity-crs certbot
sudo systemctl is-active pr0tect
sudo systemctl is-enabled certbot.timer
sudo systemctl list-timers certbot.timer
```

## Automatic renewal for listener certificates

Use a dedicated Ubuntu VM with the distribution Certbot package. The installer enables the system Certbot timer and creates a deploy hook for lineages named exactly `pr0tect-SERVICE_ID`. The system timer may also renew other Certbot lineages on that VM. Only the reserved prefix is deployed to pr0tect. Do not reuse a service ID while its old lineage and deployment file remain.

One-time enrollment needs control of the domain and a noninteractive ACME challenge. The example below applies only if the DNS zone is already hosted on Cloudflare. For another provider use its Certbot DNS plugin and preserve the certificate name. No public inbound management or HTTP port is required for DNS validation. The VM needs outbound access to the ACME authority and provider API. Publicly issued names may appear in certificate transparency logs.

1. Choose a service ID such as `portal`. Create a DNS API token limited to DNS edits for the required zone. Store it only on the VM. Never paste it into chat, a command line, a ticket or Git.
2. Install the matching DNS plugin. Create the credentials file once and set root-only permissions.

```bash
sudo apt-get install -y python3-certbot-dns-cloudflare
sudo install -d -m 0700 /root/pr0tect-dns
sudo touch /root/pr0tect-dns/cloudflare.ini
sudo chmod 0600 /root/pr0tect-dns/cloudflare.ini
sudoedit /root/pr0tect-dns/cloudflare.ini
```

In the editor add `dns_cloudflare_api_token = YOUR_ZONE_TOKEN` using your actual value. Save and close the editor.

3. Obtain a certificate and deploy the initial bundle. Replace the example service ID with the exact ID in the wizard.

```bash
(
  set -e
  read -rp 'Public DNS name you control: ' hostname
  service=portal
  sudo certbot certonly --dns-cloudflare --dns-cloudflare-credentials /root/pr0tect-dns/cloudflare.ini --cert-name "pr0tect-$service" -d "$hostname"
  sudo /etc/letsencrypt/renewal-hooks/deploy/pr0tect "/etc/letsencrypt/live/pr0tect-$service"
  sudo certbot renew --cert-name "pr0tect-$service" --dry-run
)
```

4. Add the service with the matching DNS name and ID. Leave the listener PEM fields empty. An existing listener checks the deployed bundle every minute. Refresh and verify **Certbot bundle loaded**, expiry and the public certificate fingerprint. A mismatched name, invalid key or stale replacement is rejected. A valid new certificate is offered on subsequent TLS handshakes without replacing the listening socket. Existing connections keep their negotiated session. Check from a real client.
5. Monitor timer failures and certificate expiry independently. A loaded bundle confirms local deployment only. It cannot prove the next ACME order will succeed. Protect `/etc/letsencrypt`, DNS credentials, `/etc/pr0tect/renewed` and listener state in encrypted backups. Test restore with egress and public traffic disabled. When decommissioning a service, check other certificate consumers before retiring its Certbot lineage and deployed key.

Self-signed trial certificates, manually uploaded PEM files, origin certificates and the management IP certificate are not enrolled automatically. Rotate those before expiry or enroll the public listener as above.

[OWASP CRS scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/) · [Certbot renewal and hooks](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates) · [Cloudflare plugin](https://certbot-dns-cloudflare.readthedocs.io/en/stable/)

## Investigate traffic

1. Open **Traffic log** and select **Refresh**. Search by client address, service, protocol, status or reason. Filter for blocked requests, WAF blocks, errors or forwarded traffic. **Export JSON** includes all matching rows, including client IPs. Handle exports as private data.
2. Check the reason. A WAF block is part of the blocked total. A request policy refusal can occur before WAF inspection. A forwarded HTTP response can have a 4xx or 5xx status from the origin. For TCP and TLS, forwarding records opening the upstream connection. DNS records a validated reply. Rejections before a TLS handshake completes are outside these counts.
3. Verify the connecting peer before choosing **Block IP**. A proxy or NAT address can represent many clients. Confirming adds a persistent single-address deny rule to this service. **Unblock** removes an individual rule. Broader ranges remain in force.
4. In **WAF & policies** select a service. Edit allowed and denied IPv4 networks, the per-IP minute limit and, for HTTPS, the methods. Use **Apply policy**. New admissions use the saved policy immediately. Existing streams stay connected. If another operator changed the policy, refresh and review the new values. To reverse a change, apply the previous settings. Test both an allowed and a denied client after a change.

The latest 1,000 decisions are held in memory across services until process exit. They omit request paths, bodies, headers and DNS names. The 24 hourly buckets cover all services, including removed ones, and include the current partial hour. Counts are checkpointed locally about once a minute and on graceful shutdown. Abrupt shutdown can lose recent counts. No traffic samples populate an empty gateway.

**Admin history** shows the latest 500 recorded changes and session events, including the operator and the selected software revision. It omits passwords, MFA codes and policy contents. A selection can precede a successful start. Confirm the running revision after restart. The local database is editable by the service account and provides no independent tamper evidence.
