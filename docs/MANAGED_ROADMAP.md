# Managed gateway features and remaining field work

[Beta.17 malware database and upload inspection](BETA17.md)
[Beta.16 managed mitigation tests and field checks](BETA16.md)
[Beta.14 acceptance and outstanding checks](BETA14.md) covers guided routing, provider setup and signed rule previews.

> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

> See [development preview and acceptance results](DEVELOPMENT_GATEWAY.md) for tenant networks, shared HTTPS, backend pools, private RD Gateway pairs and Threat Intelligence. The following notes describe the earlier release.

**Development branch** · [WAF inventory, policy controls, dashboard evidence and open acceptance items](GATEWAY_ACCEPTANCE.md). The installed beta release is unchanged.

[Installation](TEST_INSTALL.md) · [Service wizard](LIVE_SERVICES.md) · [Readiness](TEST_READINESS.md)

This development build adds operator controls and tools for the eight remaining criteria. A successful probe, generated configuration or local rehearsal cannot grant field acceptance.

## Choose a service

In **Protected services → Add service**, select a preset, review all fields, then use **Test origin & review**. Each service needs a private origin, a unique listening port and an explicit source allowlist. Forward only the selected application ports. Keep HTTPS 8787 private.

| Preset | Default VM → origin | Inspection and limits |
| --- | --- | --- |
| Website or Exchange web | TCP 8443 → 443 | HTTP/1.1 inbound WAF. 1 MiB request and 4 MiB response limits. No upgrades, streaming or connection-bound authentication |
| RD Gateway | TCP 8443 → 443 | Private TCP pass-through. TLS terminates at the actual gateway |
| RD Gateway companion | UDP 3391 → 3391 | Optional, private and dependent on a matching TCP connection |
| SMTP submission, IMAPS, SSH | TCP 1587 → 587, 1993 → 993, 2222 → 22 | Private TCP pass-through. No payload inspection or TLS added by pr0tect |
| Private DNS | UDP 1053 → 53 | Bounded queries to a private resolver |

### Observe client traffic

Use **Protected services → Exchange checks** on an HTTPS service or **RD Gateway checks** on a private TCP relay to port 443. Only select the checks that match the actual application. The traffic view is separate from **Run origin checks**. Use an isolated service with one known client for each version pair.

1. Record the exact server and client builds as dotted numbers. These are operator labels. Confirm them on the actual machines.
2. Start the listener, then select **Start observation** before opening the client connection. Complete the workflows described below. Use **Refresh counts** for a fresh snapshot. Reopening the checks page retrieves the current window.
3. Select **Stop observation** and **Export counts** before starting another version pair. Store the report privately with independent client and server results. The export identifies the service and gateway build. It excludes request URLs, client addresses, headers and payloads.
4. Repeat after changing a policy. The window freezes after two hours, when the listener stops or when its source policy is edited. Replacing the listener or restarting the gateway discards the in-memory window. Concurrent operators see the same counts. Start and stop actions appear in admin history.

Counts start at zero and include all clients on that listener. Neither a successful origin check nor these observations can establish that authentication or an application workflow completed. The export leaves `native_verified` false. The existing traffic log has its own retention and access controls.

**Exchange.** The new-service preset includes GET, HEAD, POST and OPTIONS. Existing policies are preserved. Check their allowed methods before testing ActiveSync. The counters separate OWA traffic, common sign-in and sign-out routes, Autodiscover XML submissions, ActiveSync OPTIONS and ActiveSync POST. They group upstream 2xx, 3xx, 401 and other responses separately from denials by the method policy or WAF. Other errors and early network refusals remain in Traffic. Health pages are excluded. No XML or mailbox content is decoded by these counters. A login redirect or a synchronization response can still represent an application-level failure.

**RD Gateway.** Start a new connection after starting the observation. Record TCP opens, closes, bidirectional traffic, idle timeouts and longest connection duration. Disconnect and reconnect from the native client. Verify session continuity independently. A single user may create several connections. Repeating this with the companion enabled records datagrams relayed in each direction for paired clients. An existing TCP flow can already have an associated UDP path when counting starts. Compare the results to the client's actual transport selection. No desktop contents are inspected.

### Exchange web · F7-03

Choose **Exchange checks** only on an Exchange HTTPS service. Supply actual numeric server and client builds. The action issues unauthenticated GET requests directly to the origin using the configured certificate identity for OWA, Autodiscover and ActiveSync health pages. It reports HTTP status and elapsed time per component without displaying response contents. Versions are operator-provided. Export the report for that combination. A 200 response can also come from a generic page.

Verify sign-in, message readback, sign-out, returned settings and both initial and incremental mailbox synchronization with a disposable mailbox for each version. Check direct and proxied results separately. Keep unsupported authentication methods, larger attachments, SMTP and opaque protocols outside the web claim. [Microsoft guidance on Exchange health probes](https://learn.microsoft.com/en-us/exchange/architecture/client-access/load-balancing).

### Remote Desktop Gateway · F1-03 and F7-04

Use a private client network or VPN. Add the TCP service first. **RD Gateway checks** verifies the TCP origin and reports whether a matching UDP companion is listening. It cannot verify an RD Gateway login. Client networking must preserve the connecting IPv4 address.

For optional UDP, use the same host and origin address, a separate service ID and the companion preset. The TCP upstream must be 443. Only a peer with an active TCP relay from the same IPv4 address can open a UDP association. Both services enforce source policies. Shared NAT weakens this association. It does not authenticate the Windows user. The UDP flow expires after 30 seconds without a client datagram. Each service permits up to 64 associations and 4,096 bytes per datagram. The minute limit counts new associations. Direct Internet access and alternative origin UDP ports are unsupported.

TCP and TLS streams can continue past one hour while active. Five minutes of inactivity in both directions closes a relay. A stalled write has a 30-second limit. Verify Windows sign-in, continuity, reconnect and UDP separately for each client build. Desktop contents remain outside inspection. [Microsoft port reference](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-plan-access-from-anywhere). The optional loopback continuity driver is `PYTHONPATH=. python3 scripts/relay_continuity.py --seconds 310`.

## Temporary restrictions · F4-06

Open **WAF & policies**, choose a service, and find **Temporary restriction**. Supply manually reviewed IPv4 reputation entries, country codes or both. Country data comes from **Admin security** mappings. No reputation subscription or automatic feed is implied. Unmapped addresses do not match. If all country mappings disappear while the rule is active, new clients are denied until rollback, expiry or data recovery.

1. Select **Preview impact**. The estimate covers distinct connecting peers from the current listener in the latest 1,000 decisions. It cannot identify future users or differentiate devices sharing one address.
2. Reject the preview or approve within three minutes from the same admin session. The 1–60 minute period starts at preview. A newer preview or policy edit invalidates the earlier one.
3. The restriction affects new admissions. Existing TCP streams continue. The rule survives restart until expiry. **Roll back restriction** ends it early. Check **Admin history** for operator decisions. Older software builds do not enforce this field, so resolve active restrictions before downgrading.

### Optional appliance console helper

The gateway never logs in to a firewall. [appliance_lease.sh](../scripts/appliance_lease.sh) is a separate, unvalidated FreeBSD console helper for a single reviewed address. Do not run it on a production device. It cannot create an alias or configure a rule. In an isolated lab, use an exclusively managed table named `pr0tect_SUFFIX` referenced only by an inbound deny rule for the intended service. Restrict the suffix to 1–20 lowercase letters, digits or underscores. Never target a shared table. Use an [OPNsense external alias](https://docs.opnsense.org/manual/aliases.html) or a dedicated [pfSense table](https://docs.netgate.com/pfsense/en/latest/monitoring/status/firewall-tables.html) where permitted.

On the appliance console run `sh appliance_lease.sh opnsense SUFFIX` or `sh appliance_lease.sh pfsense SUFFIX`. Enter the exact reviewed IPv4 address and the Unix expiry shown in the gateway. Verify the table and address before approval. Enter rejects. Ctrl+C requests early removal. Keep the console open until removal is confirmed. The helper checks membership and never flushes a table. Reloads can discard runtime changes. A crash or forced termination can prevent cleanup. Independently verify removal and inspect stale locks in /var/run before reusing a table. The local and appliance lifecycles are separate. Reversing one does not reverse the other.

### Interrupted appliance leases

The helper records the owning process, platform, exact address and expiry under a private temporary lock in `/var/run`. It checks membership during the lease. Failed cleanup leaves the ownership record for review. If the console was lost, verify exclusive control of the table and the original approved restriction before running `sh appliance_lease.sh opnsense SUFFIX recover` or `sh appliance_lease.sh pfsense SUFFIX recover`. Enter the original address. Recovery refuses a different family, an address mismatch or a live owner. Press Enter to cancel. Type `REMOVE` only after verifying the displayed expiry and address. The helper checks removal before releasing the lock. It leaves other entries alone.

Recovery cannot identify a new owner that independently reused the same address. Stop if another writer, a ruleset reload or a reboot may have changed ownership. Missing records or interrupted recovery require manual inspection. No recovery task runs in the background. [Console tests](../scripts/test_appliance_lease.py) exercise both labels against temporary files.

## Provisioning and encrypted transfer · F5-01

For a new headless guest, [create a private configuration CD and verify first boot, reboot and inactive recovery](APPLIANCE.md). For existing cloud-init automation, use the plain user data option below.

From the matching checkout generate user data with `python3 scripts/appliance_config.py proxmox > user-data`. Substitute `hyper-v` or `vmware` for those guest families. Use a dedicated Ubuntu 24.04 cloud image with cloud-init, console access, outbound HTTPS, systemd and one eligible private IPv4 address. Supply the generated user data through your hypervisor's cloud-init datasource. It checks the guest virtualization family, verifies the pinned installer and checks service startup. KVM detection alone does not establish Proxmox host identity. No SSH keys, host credentials or setup links are embedded. On the guest console use `sudo /usr/local/sbin/pr0tect-admin setup-link` for an unenrolled appliance. Check the certificate fingerprint before using the link. The command refuses existing accounts.

For listener migration, use matching builds and a maintenance window. Back up the entire original VM first. On the source stop pr0tect with `sudo systemctl stop pr0tect`, then run `sudo /usr/local/sbin/pr0tect-admin backup`. Supply a unique long passphrase twice. Copy the encrypted /var/lib/pr0tect/listeners.p0 through a trusted transfer method. Preserve the passphrase separately. The tool never overwrites a prior transfer file. Restart the original only if it remains the designated active gateway.

Enroll a fresh destination, stop its service, and place the encrypted file at the same location, owned by pr0tect and mode 0600. Run `sudo /usr/local/sbin/pr0tect-admin restore`, then `sudo systemctl start pr0tect`. Restore refuses existing listeners. It authenticates the archive with AES-256-GCM and a scrypt-derived key, validates each definition, and stages listeners stopped. Verify policies and keys before starting them individually. Reconfigure local GeoIP mappings and Certbot separately. Transfer includes private listener keys but excludes admin accounts, gateway management identity, history, issuance credentials and external firewall state. Never expose two active gateways accidentally. See [full VM recovery](OPERATIONS.md#back-up-and-restore).

## Performance and independent review · P6-05, F5-05 and P6-08

Use the matching checkout in a private Python environment with the pinned requirements. Set `PYTHONPATH=.` at the project root. Run performance tools only on disposable isolated guests. No measured result is collected by the installer.

- Use the [three-guest capacity runner](CAPACITY.md#three-guest-capacity-runner) for the separate client, gateway and origin workload. It checks the host and build identities before measuring HTTP/1.1 and HTTP/2 over mutual TLS.
- `python3 scripts/target_capacity.py short /private/new-short` and `full` compare on/off p95 and p99, throughput, CPU and memory across six pairs. Full runs use 300 seconds warm-up and 900 seconds measurement per trial. Allow at least six guest CPUs for four gateway CPUs plus local client and origin. Single-guest data cannot satisfy the separate-host criterion.
- `python3 scripts/target_capacity.py workers /private/new-workers` requires 40 or more visible VM CPUs. It records 10- and 40-worker comparisons, distribution, resource use, worker interruption, recovery and policy consistency. Three CPUs are reserved for the local test client and origin. The report identifies actual allocation. Retain raw results, including possible audit gaps.
- [Independent release review](RELEASE_REVIEW.md) uses distinct encrypted Ed25519 keys held separately outside the repository. The publisher runs `python3 scripts/sign_review.py publisher --key /private/publisher.pem --output /private/build.json`. A separate assessor verifies the public key independently, reviews the exact package and writes findings outside the checkout. The assessor runs `python3 scripts/sign_review.py reviewer --key /private/reviewer.pem --output /private/packet.json --signature /private/build.json --publisher-key PUBLIC_HEX --findings /private/findings.txt --result findings-open`. Only an assessor who has completed review should select `reviewed`. Verify with the existing review tool and independently pinned public keys. This procedure does not sign the GitHub channel automatically or authorize deployment.

## Compare client results with traffic counts

Run from the matching source checkout with the project environment active. Keep each version pair in a private directory. After stopping a window, save **Export counts** as `counts.json`. Use fresh filenames for every run.

```bash
umask 077
PYTHONPATH=. python3 scripts/client_review.py counts.json > worksheet.json
# Record direct and proxied client results in the worksheet before continuing.
PYTHONPATH=. python3 scripts/client_review.py counts.json worksheet.json > comparison.json
```

Replace each observed outcome with `pass` or `fail`. Leave untested items as `untested`. Keep identifiers unchanged. The worksheet includes a digest of the export to catch accidental mix-ups. It provides no signature. Use the exact same export for both commands. Keep native client evidence separately.

The comparison flags direct successes followed by proxy failures. It looks for Exchange route responses including two sync submissions. For RD Gateway it checks bidirectional connections, closure, a connection longer than one hour and traffic in each UDP direction. These are screening criteria. Even complete counts cannot establish a successful native workflow. Optional UDP stays uncovered when untested. Exit 1 means incomplete evidence, exit 2 means invalid input and exit 0 on comparison means ready for independent review. No comparison grants acceptance.

## Uncertain firewall additions

If the appliance fails to confirm an addition, the console helper leaves the ownership record and reports an error. Inspect the dedicated table immediately. The entry may still be active. Verify ownership before using interrupted lease recovery. Automatic rollback applies only after confirmed addition.

## Beta.19 coverage and lab follow-up

Use the [acceptance report and remaining work](BETA19.md) for advisory sources, coverage evidence, optional IP filtering, AI restrictions and migration requirements.
