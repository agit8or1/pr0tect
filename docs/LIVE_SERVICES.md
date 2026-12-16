# Protect a live service

> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

[Managed features and remaining field work](MANAGED_ROADMAP.md)

[Inbound WAF, private TCP, UDP DNS, metrics and automatic certificate renewal](PROTECTION.md)

This branch adds opt-in listeners to the [systemd installation](TEST_INSTALL.md). The foreground demo and exported dashboards cannot open live listeners. Upgrading preserves existing accounts and synthetic monitors and never converts them into real routes.

## Before the first connection

Use a dedicated VM and a service you administer on a separate private IPv4 server. Keep management port 8787 reachable only from a trusted admin network. Verify the installer fingerprint before uploading keys. Start with one test client and a noncritical origin. Preserve a rollback route before changing DNS or NAT.

## Protection → Add service

See [guided setup](BETA14.md) for the five steps, route preview and RD Gateway option.

1. Give the service a unique lowercase ID. Choose HTTPS for HTTP/1.1 applications or TLS relay for protocols that begin with a TLS handshake. Clients must send SNI for the client-facing DNS name.
2. Enter the client-facing DNS name, such as `portal.example.com`. Use a private VM port such as 8443. The [development preview](DEVELOPMENT_GATEWAY.md) supports shared HTTPS frontends and optional TCP 443. Keep 8787 for administration.
3. Enter the private origin IPv4 address and TLS port. Enter the DNS name on the origin certificate. The gateway connects directly to that address, verifies that name and sends the client-facing host as the HTTP Host. If your origin uses an internal CA, upload its PEM trust bundle.
4. For HTTPS choose a safe GET path, such as `/health`, returning 2xx or 3xx without credentials. Redirects are never followed. Select just the methods required by the application.
5. Allow only the client addresses or CIDRs you intend to serve. Separate entries with spaces or commas. Deny entries take precedence. Limits use the direct peer address. A firewall that rewrites client sources will cause shared limits. Choose a per-IP connection limit for each 60-second window.
6. Upload a listener certificate chain and matching unencrypted PEM key. For private trials leave both blank to generate a self-signed certificate valid for 90 days. Download only the public certificate from the listener card and verify its fingerprint before relying on it. Service files under `/var/lib/pr0tect/listeners` include private keys. Restrict access and encrypt backups.
7. Select **Test origin & review**. Confirm the identity, HTTP result where applicable, client policy and certificate fingerprint. **Enable reviewed service** repeats the test, binds the listener and persists it. An origin test alone does not verify the inbound path.

## Verify before cutover

From an allowed machine use a temporary DNS override or the following example. Substitute the actual hostname, VM address, port, public certificate file and path. For a publicly trusted certificate omit the `--cacert` pair.

```bash
curl --resolve 'portal.example.com:8443:VM_PRIVATE_IP' --cacert listener.pem https://portal.example.com:8443/health
```

Verify the expected response and **Refresh** the listener counters. Confirm a client outside the allowlist is blocked and does not appear in the origin log. Test the real application and its login, redirects and downloads. For a public HTTPS name, the firewall can map external TCP 443 to the selected VM port while preserving source addresses. Point traffic at that path, then restrict direct origin access to the gateway. No wizard action changes DNS or firewalls.

## Operations and limits

**Stop** disconnects active clients and disables automatic startup for that service. To change settings, stop, edit, test and enable. Blank certificate fields during edits keep existing material. Replace certificates before expiry. **Remove** deletes the stopped service file. If a route fails, restore the previous network path before stopping it. Enabled services return after restart. Counters reset. External notifications are not configured. Automatic listener renewal requires Certbot enrollment.

HTTPS enforces host, request framing, method policy, path checks and size limits. It replaces incoming forwarded IP headers with the direct client address. Limits are 1 MiB requests, 4 MiB responses and 20 seconds per exchange. Streaming, HTTP/2, WebSockets and compressed requests are unsupported. TLS relay terminates TLS and re-encrypts to a verified origin, with a five-minute idle timeout and one-hour session cap. It does not inspect application messages. HTTPS and TLS relay allow 64 concurrent sessions per listener and up to 32 configured services. For end-to-end STARTTLS or mutual TLS choose private TCP pass-through. Private DNS over UDP has separate limits.

The Atlas lab dashboard, custom rules, findings, GeoIP management policy, lab traffic controls and honeypot do not enforce live application rules. Use the listener controls for live traffic. This is an initial live gateway for controlled evaluation. It has not been validated for public production exposure or as a comprehensive WAF.
