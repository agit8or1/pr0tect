# Beta.24 · Scan rules by service

![Dashboard showing the gateway total and checks by service](gateway-evidence/beta24/gateway-1366x768.png)

## How many checks apply to this service?

Under **Service health**, find the HTTPS service and read its HTTP check count. Open **HTTP scan rules** beside Requests to compare services. The gateway counts shared OWASP IDs once across running services. Adding individual service totals can double-count them.

Each service count includes attack-tagged OWASP rules within the configured paranoia level after ID removals, enabled custom path blocks and assigned virtual patches in blocking or monitoring mode. A stopped service contributes zero. **Check WAF** means the gateway could not confirm the worker inventory or policy level. Check worker health and service configuration before relying on that count.

## What actually matched?

Choose a time range on the dashboard. Open **HTTP scan rules**, expand **View requests** under a service and select a rule ID. The detail shows retained events for that service instance and rule, with the outcome and a private path fingerprint. Close the dialog and reopen it for a fresh snapshot.

![Observed OWASP rule IDs, blocked requests and last matches](gateway-evidence/beta24/scan-evidence.png)

The list uses request findings recognized by the current CRS catalog. Earlier versions, expired records, response-only IDs, custom rules and patch matches are outside this list. **Blocking evaluation** identifies IDs from CRS blocking evaluation files. Several rules can match one request. The blocked count shows the request outcome and cannot establish that one rule caused the block.

## Isolated lab results

- CRS 3.3.5-2 loaded 227 attack-tagged rules. At level 1, 137 were within policy, 76 above it and 14 lacked a recognized level. No custom rules or patches were assigned in this capture. The service had 137 configured checks. Conditions and exceptions determine which ones run.
- 14 distinct tagged IDs appeared on 7 of 32 requests, including a score evaluation. A rule may recognize many variants. This evidence cannot establish a unique threat count or CVE coverage.
- [Gateway validation](gateway-evidence/beta24/validation.json) recorded 20 expected blocks with no origin receipts and eight expected forwards with receipts. Four unscored observations reached the origin (SSRF indicator, template syntax and two XML cases). These remain coverage gaps. Median lab round trip was 52 ms across all 32 requests. Production capacity is unmeasured.
- Playwright compared counts to gateway snapshots, opened matching records, and checked desktop fit at [1280×720](gateway-evidence/beta24/gateway-1280x720.png), [1366×768](gateway-evidence/beta24/gateway-1366x768.png), [1600×900](gateway-evidence/beta24/gateway-1600x900.png) and [1920×1080](gateway-evidence/beta24/gateway-1920x1080.png). The [light theme](gateway-evidence/beta24/gateway-light.png) uses the same data. The screenshots use isolated traffic and a synchronized advisory snapshot.
- [Customers](gateway-evidence/beta24/customers.png) groups services and access permissions. See the [customer guide](BETA23.md) for setup and role boundaries.

## Upgrade and recovery

No new dependencies, database migration or changes to enforcement from beta.23. The dashboard groups existing retained events locally when you open the breakdown. It sends no new request content to external services. Back up the private VM, follow [upgrade and rollback instructions](UPDATE_CHANNELS.md) and verify each route after restart. This beta remains for isolated testing.
