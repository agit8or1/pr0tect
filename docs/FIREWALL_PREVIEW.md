# Offline firewall preview

[Managed features and remaining field work](MANAGED_ROADMAP.md)

Use a pr0tect administrator session with an approved service and a saved monitor policy that includes [source information](../examples/source-policy.json). This feature is self-contained. It never connects to an appliance, sends a request to another application, edits the gateway policy or changes live traffic.

In a synthetic workspace with the example source policy, preview a 15-minute restriction on one documentation address.

```text
firewall-preview portal opnsense 198.51.100.1 --minutes 15
```

The result lists reputation and geographic reasons from the local snapshot. It returns a keyed address tag, the service and policy revisions, a random reference and a UTC expiry. Keep addresses out of shell history by using the interactive session. The preview record omits the raw address. A trusted proxy without a verified source, an explicit allow entry, an unknown required country, missing matches or a feed that will expire before the preview ends prevents approval. A static snapshot provides no external freshness guarantee.

For a pending result, replace REF with the returned reference. Use the same service and target throughout.

```text
firewall-review portal opnsense REF status
firewall-review portal opnsense REF approve
firewall-review portal opnsense REF rollback
```

Use `reject` instead of `approve` to end a pending preview. The only approval effect is a local transition to `simulated`. The time window starts at preview creation and lasts 1–60 minutes. A status check records expiry, clock reversal or a changed revision. An invalid transition fails without committing any change. A terminal decision cannot be reused. Simulation records remain in the local workspace.

The [tests](../scripts/test_firewall.py) run the lifecycle separately under the `opnsense` and `pfsense` labels. These labels partition local records. They do not demonstrate support on either appliance. Native rejection, expiration and rollback evidence remain open.

Use `firewall-reconcile portal opnsense` or `firewall-reconcile portal pfsense` to recheck up to 100 stored decisions together. Repeat with `--after REF` if a cursor is returned. Tampering aborts the entire page. A successful check records expired and invalidated decisions and returns references, states and expiration times. No appliance is contacted.
