# Beta.23 · Customers and HTTP scan rules

![Gateway overview with an HTTP scan rules total beside Requests](gateway-evidence/beta23/gateway-1366x768.png)

## What does the highlighted number mean?

Open **HTTP scan rules**, next to Requests. It counts HTTP checks configured for running HTTPS services. This is a current snapshot, independent of the traffic chart’s time range.

- **OWASP rules** count each attack-tagged ID once if it falls within at least one running service’s paranoia level. Explicit ID removals are excluded. A rule can apply to more than one service.
- **Custom rules** count enabled service-specific checks.
- **Virtual patches** count bound monitoring and blocking checks on running services. A pending, suspended or detached proposal adds nothing.

Monitoring contributes to the count without blocking. A request may trigger only some checks. Request conditions, exceptions and anomaly scores affect decisions. Use **Traffic** to see observed matches and blocks. The dashboard shows zero with no running HTTPS route. If any running service lacks a ready WAF or policy levels are unavailable, the tile says **Check WAF** and the breakdown explains what can be measured.

The isolated capture shows 137 eligible OWASP IDs, no custom rules and no patches. Its total is 137. Advisory records, inactive templates, malware signatures and IP reputation ranges are separate inventories. A rule can detect many variants, so a unique number of prevented threats cannot be inferred from these counts.

[1280 × 720](gateway-evidence/beta23/gateway-1280x720.png) · [1600 × 900](gateway-evidence/beta23/gateway-1600x900.png) · [1920 × 1080](gateway-evidence/beta23/gateway-1920x1080.png) · [Light theme](gateway-evidence/beta23/gateway-light.png) · [Rule inventory and advisory evidence](BETA22.md)

## When to create a customer

A customer is the organization that owns a group of services. Use **Default customer** for a single organization. Create another customer when a separate organization needs independent permissions, policies, quotas or reporting. Multiple sites can belong to the same customer.

![Customers inside the platform administration menu](gateway-evidence/beta23/customers.png)

1. Open **Manage → Customers** or select the customer count on the dashboard. Platform administrators keep the main menu, search and theme controls.
2. Use **Add customer** to set a stable ID and display name. Open **Customer settings** to configure limits and policy.
3. Assign the appropriate role under **Accounts and permissions**. Role changes end existing sessions. Verify the new access with a separate account.
4. Open **Services → Add service** and choose the appropriate organization and network. Verify routing and restrictions before enabling traffic.

The direct /customers address and reloads preserve this view. Restricted accounts see a separate navigation list of assigned customers. The server does not deliver platform state to these accounts and still rejects platform API requests.

## Verification and upgrade

Screenshots show the managed UI on a private VM with isolated requests, test customers and a synchronized advisory snapshot. Playwright exercised desktop and mobile navigation, policy save and reload, a scoped auditor, and the scan breakdown. Backend tests checked policy deduplication, unavailable workers, stopped routes and role boundaries.

No database migration or new runtime dependency from beta.22. Take an encrypted snapshot before using **Updates → Check GitHub**. Confirm customer access, service bindings and worker health after restart. See [upgrade and rollback instructions](UPDATE_CHANNELS.md).
