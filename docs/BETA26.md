# Beta.26 · OWASP coverage by service

## Preview a signature upgrade

On a private clone, open **Dashboard → Check & update signatures**. If an update is available, the gateway verifies the signed archive and loads the candidate into isolated workers. Review **OWASP checks by service** before approving. Services sharing both the current and proposed worker pools appear together. Their count applies to each service.

![Signed preview with before and after counts and the IDs gained and lost](gateway-evidence/beta26/signature-impact.png)

The top line counts attack-tagged rules accepted by the default worker. Service counts use the selected worker, accepted IDs, configured paranoia level and whole-rule removals. The preview includes configured services even when stopped. It excludes untagged setup directives and IDs without a recognized level. Request conditions, scoped exceptions and scoring thresholds still affect enforcement.

**Show IDs** expands the changes. A revised ID means the parsed definition hash changed, which can include metadata changes. These numbers cannot establish a count of distinct attacks or CVEs prevented. [Reading detection matches](BETA25.md)

## Isolated signed release test

| Measurement | CRS 3.3.5-2 | CRS 4.31.0 |
| --- | ---: | ---: |
| Default worker, loaded attack-tagged rules | 227 | 292 |
| Portal, level 1, inbound blocking | 137 | 159 |

The service gained 39 eligible IDs and lost 17. Another 120 retained IDs had changed definition hashes. Playwright compared the proposed 159 with the [actual worker-backed policy view](gateway-evidence/beta26/signed-policy.png) after approval. Three grouped virtual patch templates passed their controls on the new version. Rollback restored 3.3.5-2. This run used the signed stable channel. It does not establish compatibility with all 4.x LTS builds.

Always review the removals and test legitimate traffic before approving. An expired ticket or replacement of a service requires a new preview. Use **Ruleset management → Rollback** to review and approve the previous selection if needed.

## Gateway update and evidence

The application upgrade preserves the selected CRS release. The signature update requires separate approval. No new dependency or database migration is needed from beta.25. Take an encrypted VM snapshot and follow the [upgrade and recovery guide](UPDATE_CHANNELS.md). Use only in an isolated lab.

Playwright checked the dashboard before the signature upgrade at [1280×720](gateway-evidence/beta26/gateway-1280x720.png), [1366×768](gateway-evidence/beta26/gateway-1366x768.png), [1600×900](gateway-evidence/beta26/gateway-1600x900.png) and [1920×1080](gateway-evidence/beta26/gateway-1920x1080.png). The [light view](gateway-evidence/beta26/gateway-light.png) and [Customers](gateway-evidence/beta26/customers.png) are isolated gateway captures. The dashboard uses a synchronized advisory snapshot.
