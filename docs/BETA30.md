# Beta.30 · CVEs with traffic checks

Select **Dashboard → CVEs with traffic checks**. Search by CVE, rule ID or route. A stopped gateway can have hundreds of thousands of advisory records and zero checks on traffic. Start by verifying an HTTPS route in **Services**.

![Dashboard with feed comparison and mode counts](gateway-evidence/beta30/gateway-1280x720.png)

## What the numbers mean

- **CVE feed records** is the local CVE List population. Each record is an advisory.
- **CVEs with traffic checks** counts distinct records named by an eligible OWASP attack rule or a bound virtual patch on a running HTTPS route. Feed membership is checked by indexed ID lookup. An unavailable worker or incomplete feed comparison is flagged. Generic signatures can match attacks that carry no CVE label.
- **Blocking policy** takes precedence if a CVE also appears on a monitoring route. Always check each route separately. Conditions, exclusions and scoring can allow a request through. These figures cannot establish verified prevention or whether a backend is vulnerable.
- **Threats & trends → CVE** counts each retained request once per referenced CVE. **Inspection matches** groups requests by matching engine and mode where recorded. Select a group for the decision and event details.

## Why 292 of 464?

An isolated load of CRS 4.31.0 with inbound defaults yielded 464 conditional rules. Of these, 292 had attack tags. The other 172 included initialization, control flow and score evaluation. The default level admitted 159 attack-tagged IDs. Their metadata explicitly referenced CVE-2014-6271, CVE-2015-4852 and CVE-2017-9805. With no running HTTPS route the traffic count is zero.

The screenshot uses the separate packaged CRS 3.3.5-2 lab with a synchronized snapshot. Its one running blocking policy had 137 eligible checks and three named CVEs among 448,769 records. No customer traffic was used. A second browser test verified a monitored virtual patch, lookup and event drill-down against a one-record test database.

[1366 × 768](gateway-evidence/beta30/gateway-1366x768.png) · [1600 × 900](gateway-evidence/beta30/gateway-1600x900.png) · [1920 × 1080](gateway-evidence/beta30/gateway-1920x1080.png) · [Light theme](gateway-evidence/beta30/gateway-light.png)

No dependency or database migration. See [upgrade and rollback](UPDATE_CHANNELS.md) and [traffic coverage](BETA29.md). Private testing only.
