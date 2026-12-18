# Beta.32 · Known exploited vulnerabilities and network checks

Open **Coverage → Known exploits** or select **Known exploited** on the dashboard. Choose **Network · no explicit reference** and select **Search catalog**. Search by vendor, product or CVE. The full catalog includes older entries beyond the seven-day changes list.

![Known exploits from a synchronized CISA snapshot](gateway-evidence/beta32/kev-catalog.png)

## Reading the results

- The gateway reads CVSS attack vectors from the local CVE List and NVD records. It separates missing and conflicting vectors. A network vector may refer to a protocol outside HTTP.
- The library includes eligible OWASP references and signed templates. Running routes include bound virtual patches. A CVE can appear in both groups. An incomplete worker inventory prevents a definitive missing-reference count.
- **Source records** opens the underlying advisory data. For network entries, **Review HTTP check** opens the existing builder with the selected identifier. Confirm a documented HTTP mitigation and test it before considering approval. Generic checks may match without naming the CVE.
- No host probes, software inventory or automatic deployment. Refresh after changing policy. If data is missing, review KEV, CVE and NVD under Schedules.

## Isolated verification

The screenshot uses 1,850 saved KEV entries. Of these, 1,372 had a network vector and 1,364 lacked an explicit library or route reference. Eight appeared in the library and three on a running test route. These numbers describe references, without establishing exploit prevention. Tests also cover search, pagination, vector conflicts, cache invalidation, missing workers and policy changes.

[1280 × 720](gateway-evidence/beta32/gateway-1280x720.png) · [1366 × 768](gateway-evidence/beta32/gateway-1366x768.png) · [1600 × 900](gateway-evidence/beta32/gateway-1600x900.png) · [1920 × 1080](gateway-evidence/beta32/gateway-1920x1080.png)

No dependency or database migration. See [traffic coverage](BETA31.md) and [upgrade and rollback](UPDATE_CHANNELS.md). Private testing only.
