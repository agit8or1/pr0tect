# Local service inventory

[Overview](../README.md) · [P1 acceptance criteria](../ROADMAP.md#p1) · [Security](../SECURITY.md)

The first working part of pr0tect records what a service owner knows about a web application. It runs offline on Linux with Python 3.10 or later and the standard SQLite module. Run the commands from the repository root as an ordinary user. Use fictional data only.

## Try the report

```sh
python3 -m pr0tect demo
```

Open `pr0tect-demo.html` in a browser. Expand **portal** to see a direct route and two disagreeing build sources. **orders** has stale evidence. **preview** lacks an owner and a route check. **support** has no recorded gaps. The four profiles use temporary storage. The HTML is self-contained. Specify a different filename to repeat the exercise.

## Keep an inventory

From a private terminal, enroll a new administrator. The default directory is `.pr0tect`. For a separate tenant use a different private directory with `--state DIRECTORY` before the command. A fresh workspace opens no network listener.

```sh
python3 -m pr0tect --as atlas/operator init
python3 -m pr0tect --as atlas/operator session
```

Choose a unique passphrase of 15 to 256 characters and enter the displayed key into a separate authenticator app. Confirm the six-digit code. Wait for the next code before starting the session. Each administrator login consumes one 30-second code. Five failed attempts lock the account for a minute. Keep the system clock accurate. Keep the terminal private, with recording disabled.

For an existing v1 lab, first back up the closed private directory. Use `upgrade` in place of `init` with the original tenant. This one-time enrollment requires the OS owner. Review and reapply any legacy profile before using it. A failed migration rolls back. To revert a successful migration, restore the backup separately with the previous code and keep it offline.

### Review a snapshot

In the five-minute session, use the following command.

```text
inspect examples/atlas.json
```

Review the tenant, hostname, owner, sources, observations, route evidence and findings. Replace DIGEST below with the displayed SHA-256 only if you approve this exact input. The [Atlas profile](../examples/atlas.json) leaves the private route unchecked and its fixed observation ages over time.

```text
apply examples/atlas.json --expect 0 --approve-sha256 DIGEST --reason "Reviewed Atlas lab inventory"
show portal
list
report pr0tect-atlas.html
policy-save examples/portal-policy.json --expect 0 --reason "Monitor two API routes"
policy portal
policy-history portal
queue portal
```

Replace JOB with the identifier returned by `queue`.

```text
run portal JOB
result portal JOB
events portal
exit
```

A queued review is bound to the submitting operator, service, tenant and profile revision. Execution rechecks permissions, refuses obsolete work and records a per-tenant HMAC over a scoped, timestamped result. The cache preserves historical review findings. Use `show` for current freshness. These tags only authenticate cached reviews within this installation. Policy bundle publication is a separate milestone.

### Review a change

Use `--expect 0` for a new service or policy and the current revision to replace it. Each save appends the authenticated author, reason, previous revision and UTC time. Review the latest revision if a concurrent edit wins. Correct mistakes by appending a new revision. The CLI keeps profile and policy history separate. For example, `show portal --revision 1`, `history portal` and `policy portal --revision 1` retrieve earlier records. Reinspect every replacement profile. Omitted fields become gaps.

A direct route takes precedence in the report. “None reported” means each declared listener had a check note and was marked as passing through the gateway. Other paths could exist. The [policy example](../examples/portal-policy.json) accepts only monitor mode and literal paths. Promotion remains disabled.

### Reproduce the record as a viewer

As administrator, run `add-viewer reviewer` and set a separate password privately. End the session. Start `python3 -m pr0tect --as atlas/reviewer session`, enter the viewer password and press Enter at the code prompt. Compare `show portal` and `policy portal` with the administrator's view. A policy write or new review job must fail. An administrator can revoke the account with `disable reviewer`. For a tenant isolation check, create a second workspace with another tenant and repeat the read with the original tenant credentials. Authentication must fail.

## Profile fields

| Field | Meaning |
| --- | --- |
| `tenant`, `service` | Required identifiers. Start with a lowercase ASCII letter or digit. Use up to 63 lowercase letters, digits, underscores or hyphens. |
| `owner`, `hostname`, `upstream`, `product`, `version_source`, `reviewed_on` | Omit unknown facts to save a draft. Use a DNS name or IP for the hostname, an HTTP(S) origin without credentials or a path for the upstream, a source identifier and a UTC review date in YYYY-MM-DD format. |
| `mode` | Defaults to `monitor`. Every other mode is rejected. No traffic flows through this program. |
| `listeners` | Each entry records `scope` (public or private), `host`, `port`, `via` (gateway, direct or unknown) and an optional `check` note. A missing note leaves a review finding. |
| `observations` | One current snapshot per `instance`, `component` and `source` identifier. Include `product`, `build` and UTC `observed_at` in YYYY-MM-DDTHH:MM:SSZ format. Keep each source's evidence when they disagree. |

The importer rejects unknown fields, duplicate keys, invalid values, future dates and profiles over 128 KiB. Each list is limited to 128 entries. Text fields are limited to 256 printable characters. Enter only intentionally selected facts from approved lab snapshots. Approval attests to the reviewed input. External source authenticity must be checked by the operator. The seven-day freshness window is an initial lab setting. The review compares products and builds within each instance and component. It flags missing declared sources and disagreements without choosing a winner.

## Operating limits

- The OS owner of the private workspace is trusted. Role checks apply to CLI operations. Do not give viewers shell or file access as that owner. For mutually untrusted operators use separate OS accounts and supervised lab sessions. There is no remote management endpoint.
- SQLite contains password verifiers, authenticator seeds, the review key and service data. Protect the entire directory, backups and terminal. There is no automated MFA recovery. Use separate factors for each workspace.
- Reports include service details, author and reason. Omit secrets from free text. Keep exports private. Existing output files are never overwritten.

## Automated check record

The December 13, 2026 Linux run used Python 3.12.16 and SQLite 3.53.1. Install the [lab dependencies](TLS_LAB.md) before reproducing the full suite from the repository root.

```sh
python3 -m unittest discover -s scripts -v
python3 scripts/dev_status.py --check
```

The [inventory tests](../scripts/test_inventory.py) cover draft records, conflicting builds, stale evidence, private storage, failure atomicity and simultaneous writes. The [access tests](../scripts/test_access.py) cover MFA, replay, lockout, revocation, policy history, changed approvals, v1 migration and overlapping service and job IDs across two tenants. The second operator is an automated viewer fixture. Independent review and a target lab run are pending.
