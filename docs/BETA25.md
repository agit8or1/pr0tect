# Beta.25 · Detection matches

![Dashboard showing HTTP scan rules and observed matches](gateway-evidence/beta25/gateway-1366x768.png)

## Read the three counts

| Dashboard | What it measures | Isolated lab |
| --- | --- | --- |
| HTTP scan rules | Current unique OWASP IDs within policy plus active custom path rules and virtual patches across running HTTPS services | 137 |
| Matches | Each distinct attack-tagged detection ID once per retained request in the selected window | 13 |
| Blocked | Requests stopped by gateway controls during the selected window | 20 |

The lab used CRS 3.3.5-2 with 227 loaded attack-tagged rules. At level 1, 137 were within policy, 76 above it and 14 lacked recognized level tags. The service had no assigned custom rules or virtual patches. Request conditions and exclusions determine which checks run. [How service counts work](BETA24.md)

## Investigate a spike

1. Choose a time range and open **Matches** to inspect request outcomes. Each request can trigger multiple detections.
2. In **Threats & trends**, choose **Signature** to rank detections. Choose **Blocking evaluation** to inspect CRS score decisions, or **All rule IDs** for every reported request ID, including unclassified IDs.
3. Open **HTTP scan rules** and expand **View requests** under a service. Select an ID to see associated events, including the gateway outcome and private path fingerprint.

![Service evidence with detection and blocking evaluation IDs](gateway-evidence/beta25/scan-evidence.png)

The same seven requests triggered 13 detection matches and seven evaluations of ID 949110. Earlier dashboards included all 20 in Matches. The updated count excludes IDs from CRS blocking evaluation files. These decisions also stay out of detection rankings and repeated-source alerts. Rule identity is based on the current CRS release and source filename. Nonstandard filenames may prevent classification.

The count excludes expired records, other CRS versions, response-only IDs and independent controls such as custom path checks. It cannot establish how many vulnerabilities are covered. Use **Coverage** to check saved service inventory against advisories.

## Verification and recovery

[Isolated HTTPS validation](gateway-evidence/beta25/validation.json) recorded 20 expected blocks without origin receipts and eight expected forwards with receipts. Four unscored observations reached the origin (SSRF indicator, template syntax and two XML cases). These remain coverage gaps. The median lab round trip for all 32 requests was 51.94 ms. Production capacity remains unmeasured.

Playwright compared the match count and all three ID groupings with retained events. It verified desktop fit at [1280×720](gateway-evidence/beta25/gateway-1280x720.png), [1366×768](gateway-evidence/beta25/gateway-1366x768.png), [1600×900](gateway-evidence/beta25/gateway-1600x900.png) and [1920×1080](gateway-evidence/beta25/gateway-1920x1080.png). The [light theme](gateway-evidence/beta25/gateway-light.png) and [customer view](gateway-evidence/beta25/customers.png) use isolated services. The advisory counts come from a synchronized snapshot.

No new dependencies, database changes or enforcement changes from beta.24. The gateway deduplicates reported IDs in memory per request. No new request content is retained. Back up the private VM and follow the [upgrade and rollback guide](UPDATE_CHANNELS.md). This beta remains for isolated testing.
