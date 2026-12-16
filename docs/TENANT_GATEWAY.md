# Tenant gateway · 0.1.0-beta.10.dev.3

Development branch only. Use an isolated private VM. No production readiness, HA, public firewall or native RD client sign-off. The [earlier preview](DEVELOPMENT_GATEWAY.md) documents the threat database, CRS compatibility and validation fixtures.

## Operator guide

Sign in as a platform administrator. Open **Customers**, create a stable ID and display name, then select that customer. Save settings and policy separately. Use **Accounts and permissions** to send an invitation privately. Supply a comma-separated list of customer IDs for delegated roles. Changing access revokes established sessions. The legacy Settings invitation grants platform access. Reserve it for trusted platform staff.

| Role | Server-authorized scope |
|---|---|
| Platform | All customers, assignments, listeners, private keys, updates and global policy |
| Customer | Assigned customers, contact details, policy, maintenance, service start, stop and probe |
| Security | Service restrictions for assigned customers |
| Operator | Start, stop and probe assigned services |
| Auditor | Read assigned customer reports, event detail and effective limits |

Delegated users land in a separate portal. Platform APIs, account management, security configuration, software updates and the full dashboard remain inaccessible. Portal events are filtered by live service instance, capped at 200 and subject to the configured display horizon. This horizon does not purge shared storage. The portal displays public certificate metadata only. Customer IDs group service policies across one or more tenant networks. Administrators should grant a new user a scoped invitation directly. Never invite a delegated account as a platform administrator first.

Under **Routing map**, register an existing local address, interface, firewall VIP label and allowed tenant CIDRs. Choose a tenant network in **Add service**. Use a stable, globally unique service ID, even when the same customer uses one protocol multiple times. Use **Suggest free port** to check configured ports. The operating system can still reject a bind. Save an incomplete draft under a private ID to resume later. This stores text configuration for that platform account, excluding PEM inputs. Browser templates and **Duplicate defaults** omit identities, private addresses, keys and credentials. Review the destination and perform the origin test before enabling.

## How routing works

The gateway indexes a frontend by local IPv4, port, TCP or UDP, and device. Firewall addresses are planning metadata. A firewall must preserve distinct destinations after translation. External port numbers may differ from both VM and origin ports. Duplicate NAT mappings to incompatible endpoints fail before activation. A public VIP configuration alone cannot establish routing or prevent bypass.

- For HTTPS, use an exact hostname and a path or directory prefix. TLS selects the certificate. The HTTP authority must agree with the name and intended port. Route selection reserves stopped paths. Each TLS backend must validate against the configured origin name and CA. HTTP inspection uses the selected service policy. Response inspection requires explicit support and configuration.
- For immediate TLS without termination select **Private TCP → TLS SNI passthrough**. The gateway accepts one visible DNS name, reads at most eight TLS records and 32 KiB of handshake data within five seconds, then relays the original bytes. ECH, unknown names, missing names and duplicate extensions are rejected. The client verifies the backend certificate. No HTTP inspection occurs.
- For source dispatch, select disjoint private tenant network contexts on a shared TCP endpoint. Service and platform restrictions still apply. These networks identify routes only. Keep authentication at the authorized backend. Use a dedicated endpoint when clients share an address.
- Private UDP supports bounded DNS queries and paired RD transport only. RD uses a dedicated TCP endpoint, independent of SNI. Phased activation uses a test ticket. UDP needs its named live parent, matching network, host, origin, client and TCP flow generation. A TCP health probe cannot verify UDP, MFA, session continuity or Windows policy.
- HTTPS and terminated TLS pools support round robin, weighted cycles, first healthy primary and least active connections. Affinity is a bounded per-service hint keyed by client IP, with configurable expiry. Drain to stop new traffic to a member while existing connections finish. Recovery requires the configured number of successful checks after failure. No healthy eligible member yields a closed path without retrying the request. RD uses one fixed origin.

### Private firewall example

| Tenant | VPN-side VIP | VM address | Private backend |
|---|---|---|---|
| A · rdg-a.example.test | 10.60.0.11 TCP 443 | 192.168.22.174 TCP 8443 | 10.10.10.20 TCP 443 |
| A | 10.60.0.11 UDP 3391 | 192.168.22.174 UDP 13391 | 10.10.10.20 UDP 3391 |
| B · rdg-b.example.test | 10.60.0.12 TCP 443 | 192.168.22.174 TCP 9443 | 10.20.10.20 TCP 443 |
| B | 10.60.0.12 UDP 3391 | 192.168.22.174 UDP 23391 | 10.20.10.20 UDP 3391 |

These are planning values. The tests used isolated loopback equivalents without assigning these addresses. Use the planned firewall worksheet for each endpoint. Preserve source addresses and route replies through the same firewall. Permit origins to receive traffic only from the authorized gateway. Verify access and bypass from authorized clients before changing DNS. Reverse a test by restoring previous DNS, disabling the corresponding NAT and allow rules and stopping the test pair. Keep TCP 8787 restricted to management.


## Policies, storage and recovery

The effective-policy panel shows platform, customer and service restrictions. The smallest rate, connection or body limit applies, in addition to service allowlists, denied networks and existing emergency controls. All deny lists apply. Geographic filtering requires local country mapping and rejects unknown locations when enabled. Maintenance and disablement stop matching sessions. Other customers retain their original bindings and settings. The blocked-event alert threshold counts blocks since startup. Maintenance notes are descriptive. Scheduled patch approvals use their own UTC windows.

The default global service limit is 32. The portal allows up to 256, subject to tenant quotas. A listener pair consumes two slots. Global connection admission defaults to 2,048, customer admission to 512 and service admission to 64. These are configurable limits, not measured capacity. Pending TLS negotiations, the eight dedicated CRS policy pools, memory bounds and worker queues have separate constraints. Validate peak and sustained load with representative inspection policies before raising quotas.

On first managed startup the gateway copies the operator SQLite database to a private pre-migration backup under the listener directory. The new gateway_roles table maps existing MFA administrators to platform access. The first enrollment and console recovery administrator receive platform access. The new customers.sqlite schema version 1 journals settings and policy revisions. Legacy services use the default customer. Existing tenant networks initialize matching customer records. Existing listener files, certificates, history and custom rules stay in place. A local rbac-v1 marker protects against reopening without the required databases. Keep all state and backups encrypted at rest.

For a disposable test guest follow the [pinned installer guide](TEST_INSTALL.md). The dev.3 evidence below uses `e6df8984ba253c7388162a3d6b13405ec6bfd827`. The current development installer selects dev.4 at `adad6adad598e019b8eb8d7d7e2a4d1736b4d06a`. The managed updater on main cannot discover this development build. The beta.9 updater was tested using the locally archived GitHub revision. The fresh package test runs with an isolated home. Neither exercises a production systemd deployment.

Before upgrading take a consistent encrypted snapshot of the entire VM, including operator, listener, settings, ruleset, intelligence, certificate and launcher state. For policy rollback select a prior version under **Customers → Configuration history**. This records another revision. For pool maintenance use **Drain** or **Resume**. Listener transfer is an authenticated encrypted archive restored inactive. Recreate the authorized network settings on the destination first. This archive is not a full system backup. For binary rollback isolate the VM and restore the complete matching snapshot. Do not run an older gateway with a new operator database. Older code can give delegated accounts platform privileges. The browser updater rejects packages missing the customer implementation once migration has run.

## Acceptance and remaining work

The [native throughput smoke check](gateway-evidence/shared-tls.json) used four concurrent clients and two separately trusted TLS origins sharing one listener. Each received its intended 50 requests. All 100 produced native inspection records. The 16-vCPU lab measured 42.18 requests/s, median 86.49 ms, p95 92.66 ms and p99 104.56 ms. Parent CPU time was 2.371 seconds. Peak parent RSS was 53,600 KiB and peak individual child RSS was 48,832 KiB. The test client and both origins ran with the gateway in an instrumented process alongside regression tests. These figures cannot size a production appliance. Repeat under expected concurrency, payloads, certificate rotation and CRS settings. Monitor actual worker RSS, CPU, queue occupancy, refusal rate and p99 before changing limits.

[Routing capture](gateway-evidence/routing.png) · [1280 × 720](gateway-evidence/dashboard-1280x720.png) · [1366 × 768](gateway-evidence/dashboard-1366x768.png) · [1600 × 900](gateway-evidence/dashboard-1600x900.png) · [1920 × 1080](gateway-evidence/dashboard-1920x1080.png) · [CVE search](gateway-evidence/cve-search.png)

### Resumable checklist

- [x] Migrate existing operators, create customers and enforce scoped reports and restricted API operations. Verify denial of platform actions and cross-tenant service mutations.
- [x] Verify two private HTTPS sites, TCP SNI passthrough, disjoint source dispatch, UDP associations from a shared client, policy rollback and disabling one customer without affecting its neighbor.
- [x] Verify weighted routing, unavailable-member exclusion, draining, recovery of routing after resume, source affinity and least-connection selection. Test encrypted transport archive isolation.
- [x] Exercise browser customer creation and policy reload, filters, zoom, NAT worksheet, templates, private draft reload, RD wizard, dashboard sizing and real feed search.
- [ ] Extend delegated administration to independent certificate lifecycle, rule authoring, per-customer intelligence subscriptions, retention enforcement and notification destinations. The current portal limits log visibility and shows in-app alerts.
- [ ] Complete all twelve wizard stages, independently reusable backend and certificate records, component editing, complete live per-customer dashboard drill-downs and per-service reputation controls. Current setup combines related steps. RD uses the dedicated routing wizard.
- [ ] Validate native Windows clients, CAP/RAP and MFA, UDP reconnects, long sessions, real device-bound VIPs, low-port capabilities, firewall mappings and systemd upgrade and recovery on disposable guests.
- [ ] Validate provider-backed AI, independently reviewed managed pack updates, CRS LTS compatibility and the prior unscored attack fixtures.
- [ ] Implement and test HA. A future standby needs authenticated versioned snapshots, independent health checks, exclusive fenced ownership with a third-party witness and refusal to accept traffic without a valid lease. No failover or split-brain protection is asserted today.

### Test ledger

The final application tree passed 508 of 517 discovered test cases with nine optional environment skips and no errors or failures. The three disjoint groups were drawn from the full unittest discovery and verified against 517 unique test IDs. Earlier runs during packaging detected a stale build inventory. The corrected pinned tree passed the container context and guest installer checks. The standalone Playwright and live feed checks are separate from the 517.

```text
test_ipsec (test_00_native.Native.test_ipsec) ... skipped 'Opt-in ESP-in-UDP lab'
test_nextcloud (test_00_native.Native.test_nextcloud) ... skipped 'Opt-in Nextcloud lab'
test_rdp (test_00_native.Native.test_rdp) ... skipped 'Opt-in native RDP lab'
test_vpn (test_00_native.Native.test_vpn) ... skipped 'Opt-in OpenVPN lab'
test_wireguard (test_00_native.Native.test_wireguard) ... skipped 'Opt-in WireGuard lab'
test_wordpress (test_00_native.Native.test_wordpress) ... skipped 'Opt-in WordPress lab'
test_linux_container (test_container.ContainerTests.test_linux_container) ... skipped 'Needs a disposable Docker host'
Ran 173 tests in 123.636s
OK (skipped=7)
test_install_and_restart (test_service_install.ServiceInstall.test_install_and_restart) ... skipped 'Disposable hosted service check only'
Ran 172 tests in 168.066s
OK (skipped=1)
test_read_iso_both_namespaces (test_appliance.Appliances.test_read_iso_both_namespaces) ... skipped 'Optional provisioning media dependency'
Ran 172 tests in 139.205s
OK (skipped=1)
```

The two pinned scripts downloaded from GitHub matched the local bytes. All 146 package files in the downloaded source archive matched the SHA-256 inventory. The candidate check staged beta.10.dev.3 from beta.9. The fresh install, tamper rejection and restart checks used disposable homes. No production services were restarted.

To repeat on an isolated Linux VM, install the pinned Python dependencies, the native distribution WAF and Playwright Chromium, then run the following from the checkout. The feed directory must contain a separately synchronized lab index. The UI checks write screenshots to the evidence directory.

```bash
export PYTHONPATH=.:scripts
python -m unittest discover -v -s scripts
python scripts/review_build.py
python scripts/check_candidate.py 95c0b39aa0ca22ff8a8cd10979c51bfdd0beccfd 42960506a4c8d34ab2673dce0d6caa5a3dc7aa63
python scripts/check_demo_install.py
python scripts/check_settings_ui.py
PR0TECT_TEST_FEEDS="$TEST_FEED_DIRECTORY" python scripts/check_gateway_ops.py
python scripts/check_shared_gateway.py
```

### Files changed from the previous local preview

```text
CHANGELOG.md
README.md
docs/DEVELOPMENT_GATEWAY.md
docs/GATEWAY_ACCEPTANCE.md
docs/LIVE_SERVICES.md
docs/MANAGED_ROADMAP.md
docs/OPERATIONS.md
docs/RELEASE_REVIEW.md
docs/SETTINGS.md
docs/TENANT_GATEWAY.md
docs/TEST_INSTALL.md
docs/build-subject.json
docs/gateway-evidence/cve-search.png
docs/gateway-evidence/dashboard-1280x720.png
docs/gateway-evidence/dashboard-1366x768.png
docs/gateway-evidence/dashboard-1600x900.png
docs/gateway-evidence/dashboard-1920x1080.png
docs/gateway-evidence/routing.png
docs/gateway-evidence/shared-tls.json
docs/gateway-evidence/validation.json
pr0tect/customers.py
pr0tect/dns_gateway.py
pr0tect/enrollment.py
pr0tect/fabric.py
pr0tect/intelligence.py
pr0tect/live.py
pr0tect/managed.py
pr0tect/management.py
pr0tect/migration.py
pr0tect/operators.py
pr0tect/rd_datagram.py
pr0tect/releases.json
pr0tect/software.py
pr0tect/team.py
pr0tect/ui/customers.html
pr0tect/ui/listeners.js
pr0tect/ui/managed.js
pr0tect/ui/operations.css
pr0tect/ui/operations.js
scripts/check_gateway_ops.py
scripts/check_settings_ui.py
scripts/check_shared_gateway.py
scripts/install-service.sh
scripts/lab_package.sh
scripts/test_customers.py
```
