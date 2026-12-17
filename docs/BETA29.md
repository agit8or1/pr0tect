# Beta.29 · Network traffic coverage

Open **Coverage → Traffic coverage** to see which listeners inspect traffic, which checks are monitoring and which can block. No software inventory or host scan is required. Previously saved advisory comparisons remain available separately for compatibility.

![Traffic coverage on the private test gateway](gateway-evidence/beta29/traffic-coverage.png)

## Read the dashboard

- **Total signatures** counts eligible HTTP checks and assigned upload scanner signatures across running routes. Select it for the mode and engine breakdown. [Counting method and upload example](BETA28.md).
- **CVEs with path checks** counts distinct CVE identifiers on assigned virtual patches. A path restriction can cover one endpoint without covering every way to exploit a vulnerability. Generic WAF checks can match traffic across many CVEs.
- **CVE feed records** and **Known exploited** describe the advisory databases. Importing a record creates no traffic check.
- **Patch matches** and **Patch blocks** count retained HTTPS requests in the selected window. Multiple matching patches on one request count once per metric. Select either count for the matching rules and decisions. Older events lack these details.

HTTPS content checks require TLS termination. Encrypted passthrough leaves the payload opaque. Malware checks apply only to supported uploads on configured routes.

## Verified in an isolated gateway

The request-only test policy had 137 eligible OWASP checks from 227 loaded attack rules. Another 76 were above the policy level and 14 had unknown levels. These numbers depend on configuration and engine state.

The private origin received the monitored request. The blocking test verified the origin received no blocked request. The event includes the rule, CVE when available and mode. The patch trace excludes the raw request target.

![Monitored virtual patch match](gateway-evidence/beta29/patch-event.png)

Chromium dashboard captures at [1280 × 720](gateway-evidence/beta29/gateway-1280x720.png), [1366 × 768](gateway-evidence/beta29/gateway-1366x768.png), [1600 × 900](gateway-evidence/beta29/gateway-1600x900.png) and [1920 × 1080](gateway-evidence/beta29/gateway-1920x1080.png). [Light theme](gateway-evidence/beta29/gateway-light.png).

No new dependencies or database migration. Follow [upgrade and rollback](UPDATE_CHANNELS.md) in a maintenance window. This beta remains for private testing.
