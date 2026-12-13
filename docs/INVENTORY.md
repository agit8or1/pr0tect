# Local service inventory

[Overview](../README.md) · [P1 acceptance criteria](../ROADMAP.md#p1) · [Security](../SECURITY.md)

The first working part of pr0tect records what a service owner knows about a web application. It runs offline on Linux with Python 3.10 or later and the standard SQLite module. Run the commands from the repository root as an ordinary user. Use fictional data only.

## Try the report

```sh
python3 -m pr0tect demo
```

Open `pr0tect-demo.html` in a browser. Expand **portal** to see a direct route and two disagreeing build sources. **orders** has stale evidence. **preview** lacks an owner and a route check. **support** has no recorded gaps. The four profiles use temporary storage. The HTML is self-contained. Specify a different filename to repeat the exercise.

## Keep an inventory

The default workspace is a new private directory named `.pr0tect`. Run the following sequence once in a fresh checkout.

```sh
python3 -m pr0tect init atlas
python3 -m pr0tect apply examples/atlas.json --expect 0 --reason "Record the lab portal"
python3 -m pr0tect list
python3 -m pr0tect show portal
python3 -m pr0tect report pr0tect-atlas.html
```

The [Atlas profile](../examples/atlas.json) leaves the private route unchecked. It also has a fixed observation date, so the version evidence ages over time. The report counts services, with one bypass status per service. A declared direct route takes priority. Missing checks or an unknown route still appear in the expanded findings. “None reported” means all listed routes were marked as passing through the gateway and had a check note. Other paths could exist.

### Review a change

Copy the example to `.pr0tect/atlas-review.json`, then edit the private listener to reflect the fictional owner's review. For example, replace its `"via": "unknown"` line with the following two fields.

```json
"via": "direct",
"check": "Lab owner confirmed a direct route in the routing table"
```

```sh
python3 -m pr0tect apply .pr0tect/atlas-review.json --expect 1 --reason "Record the private route"
python3 -m pr0tect history portal
python3 -m pr0tect show portal --revision 1
python3 -m pr0tect show portal --revision 2
```

Each save replaces the entire current profile and retains all previous revisions. Omitted fields become gaps. Use `--expect 0` to create a service and the current revision to update it. If another write wins, review the latest profile and reconcile the changes before retrying. A failed transaction leaves the prior revision intact. To correct a mistake, save the corrected profile as a new revision with a reason. A historical read shows the saved facts with freshness evaluated at read time.

Use `--state DIRECTORY` **before** the command to select another private workspace. For example, `python3 -m pr0tect --state .pr0tect/harbor init harbor` creates a second database. Applying the Atlas profile there fails because the tenant differs. Reads and reports use the tenant stored at initialization. No command accepts a tenant override for an existing workspace.

## Profile fields

| Field | Meaning |
| --- | --- |
| `tenant`, `service` | Required identifiers. Start with a lowercase ASCII letter or digit. Use up to 63 lowercase letters, digits, underscores or hyphens. |
| `owner`, `hostname`, `upstream`, `product`, `version_source`, `reviewed_on` | Omit unknown facts to save a draft. Use a DNS name or IP for the hostname, an HTTP(S) origin without credentials or a path for the upstream, a source identifier and a UTC review date in YYYY-MM-DD format. |
| `mode` | Defaults to `monitor`. Every other mode is rejected. No traffic flows through this program. |
| `listeners` | Each entry records `scope` (public or private), `host`, `port`, `via` (gateway, direct or unknown) and an optional `check` note. A missing note leaves a review finding. |
| `observations` | One current snapshot per `instance`, `component` and `source` identifier. Include `product`, `build` and UTC `observed_at` in YYYY-MM-DDTHH:MM:SSZ format. Keep each source's evidence when they disagree. |

The importer rejects unknown fields, duplicate keys, invalid values, future dates and profiles over 128 KiB. Each list is limited to 128 entries. Text fields are limited to 256 printable characters. Enter only intentionally selected facts from approved lab snapshots. The importer does not authenticate the source. The seven-day freshness window is an initial lab setting. The review compares products and builds within each instance and component. It flags missing declared sources and disagreements without choosing a winner.

## Operating limits

- The local OS account owns the directory and database. Keep the parent directory trusted. The CLI rejects shared permissions on the state directory or database. An operator with filesystem access to two workspaces can open both. Separate OS accounts are needed to separate operators at this stage.
- The SQLite database, command output and HTML are plaintext. Reports include hostnames, change reasons and the local author. Keep notes free of secrets. Store exports outside the project in a private location. An existing report is never overwritten.
- This is an inventory history. There is no tamper-resistant audit store, role-based access, MFA, automatic certificate handling, live inspection, enforcement or external integration. No service or coverage claim is verified by this report.

## Automated check record

On December 13, 2026, the local Linux run used Python 3.12.16 and SQLite 3.53.1. All 14 [inventory tests](../scripts/test_inventory.py) and 14 existing tests passed. Reproduce the run with the following commands.

```sh
python3 -m unittest discover -s scripts -v
python3 scripts/dev_status.py --check
```

| Roadmap item | Evidence and remaining work |
| --- | --- |
| P1-01 | The CLI round trip, saved revisions and missing-field tests cover the service record. |
| P1-02 | The listener test separates public and private paths and distinguishes direct, unknown and documented gateway routes. Checks are operator declarations. |
| P1-06 | The demo runs with sockets disabled. The importer defaults to monitor mode and refuses enforcement. Recheck when a network service exists. |
| P1-07 | Two isolated databases use identical service IDs and hostnames. Missing and conflicting scopes fail. Authenticated sessions, jobs, signing, caches and event storage remain open. |
| P1-08 | The tests compare per-instance sources, preserve conflicting observations and exercise the seven-day boundary. External source approval and automatic ingestion remain open. |

The automated checks ran locally. A target lab run, independent pilot review and production evidence are still outstanding.
