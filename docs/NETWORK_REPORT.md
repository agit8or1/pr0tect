# Correlate m0nitor probes with service health

The [report](../pr0tect/network_report.py) compares the last twelve authenticated health transitions of one saved service with one selected network probe. Use only a trusted, consistent offline SQLite backup made with the SQLite backup API. A copy of a live database may be missing recent writes.

## Prepare a minimal export

In a private directory on the offline analysis host, select the exact m0nitor site and probe. The example assigns probe 4 at site branch to billing in the atlas workspace. The operator must verify that association. The exporter requires lowercase identifier-style site names. Site and probe ID come from the snapshot. The customer and service labels are supplied by the operator.

```sh
python scripts/export_probe.py snapshot.sqlite samples.json atlas billing branch 4
```

The [exporter](../scripts/export_probe.py) opens the snapshot read-only and creates a new owner-only JSON file. It reads at most 512 rounds from an enabled probe and omits addresses, probe targets, packet details, raw requests and error descriptions. Keep the projection private. Never load an unfamiliar database. The JSON projection is unsigned and requires a trusted transfer.

In an administrator session for atlas run `m0nitor-report billing branch 4 samples.json`. This reads the local health record and does not publish data to m0nitor. The command does not change policies, send alerts or assign blame for an outage.

## Linux acceptance

On December 14 the [transition test](../scripts/test_health_watch.py) used the original [m0nitor summarize and store functions](https://github.com/agit8or1/m0nitor/blob/caa910e3f8d0ccd47a4c3ef51a1858307ba6d3f2/app/netmon/quality.py) with synthetic latency samples in a disposable database. The ordinary test suite reproduces the rows without an external checkout.

| Gateway transition | Preceding probe |
| --- | --- |
| Healthy | Responding |
| Failing | Unreachable |
| Down | Partial loss |
| Recovered | Responding |

Only observations at or before a transition are eligible. The maximum age is one probe interval capped at 120 seconds. An older sample returned unknown. A maintenance, pause or stop event is not evaluated. [Validation tests](../scripts/test_network_report.py) reject conflicting scope, malformed values and duplicate or future timestamps. This is historical correlation. A responding probe can still be slow, and a coincident loss cannot establish a cause.
