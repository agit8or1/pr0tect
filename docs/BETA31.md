# Beta.31 · Available and active checks

**No HTTPS route** means the gateway has no running route for HTTP inspection. Open **Coverage → Traffic coverage** to see the rule library, then use **Add service** to configure a private HTTPS listener. Review the certificate, hostname, origin and security policy. Test on an isolated service before routing real traffic.

![Dashboard before adding a route](gateway-evidence/beta31/before-routing.png)

## Why the counts differ

The CVE feed is a catalog of vulnerabilities. Local privilege problems, device bugs and many other vulnerabilities have no reliable HTTP signal. Generic attack checks can catch requests across multiple vulnerabilities without listing any CVE IDs.

- **CVEs in rule library** counts distinct feed records explicitly named by eligible OWASP rules or signed templates. Without a running HTTPS service the preview uses the ready default worker policy. Review worker health if this count is incomplete. When feed comparison is unavailable, the library can still list references.
- **CVEs on routes** requires an eligible rule or a bound, enabled virtual patch on a running HTTPS route. The count stays zero with no route. The catalog preview cannot activate a policy.
- **Blocking policy** describes configuration. Use [traffic evidence](BETA30.md) to review actual decisions. A CVE reference alone cannot establish protection.

![Rule sources and assignment status](gateway-evidence/beta31/rule-library.png)

## Verification

The isolated Chromium screenshots use a private lab and retained feed snapshots. Before adding a service the library named 12 feed records and zero were assigned. A separate isolated load of CRS 4.31.0 produced 159 eligible default rules naming three CVEs. The signed pack named nine more. Counts change with the selected policy, pack and feed. Tests cover overlap, removed rules, missing policy levels, stopped services and feed membership.

[1280 × 720](gateway-evidence/beta31/gateway-1280x720.png) · [1366 × 768](gateway-evidence/beta31/gateway-1366x768.png) · [1600 × 900](gateway-evidence/beta31/gateway-1600x900.png) · [1920 × 1080](gateway-evidence/beta31/gateway-1920x1080.png) · [Light](gateway-evidence/beta31/gateway-light.png)

No new dependencies, database migration or changes to request enforcement. Follow [upgrade and rollback](UPDATE_CHANNELS.md) during a maintenance window. Private testing only.
