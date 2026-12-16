# pr0tect v0.1.0-beta.14

**Available for isolated testing on [main](https://github.com/agit8or1/pr0tect/tree/main).** The [gateway build](https://github.com/agit8or1/pr0tect/commit/d0f7bf864e72cd35a79dde2aa3f20ee6bf931da1) includes the new dashboard and [Settings](docs/SETTINGS.md). The repository also includes companion scripts. Guests on the legacy wizard channel need the [channel migration](docs/TEST_INSTALL.md#existing-installation--upgrade-to-live-service-protection) before the new dashboard appears.

The pinned package SHA-256 is `e2c8313d79100aa9284d265e6196c4ee8f4a6d6f75c74e8044be0048bf2ffd98`. The package revision precedes the installer and documentation commits by design.

## New in beta.14

Use [guided setup](docs/BETA14.md) for services, signed rule previews and AI suggestions. Upgrading the application keeps the current OWASP package and provider settings.

## Beta.13

Add installed versions in **Threat Intelligence → Protection Gaps**. Open **Service findings** to prioritize applicable KEVs, critical issues and missing protections. See [assessment and staging](docs/BETA13.md).

## Beta.12

Open **Threat Intelligence → Schedules** for live synchronization status. The dashboard now highlights recent unmapped CVEs and KEV additions. See the [operator guide](docs/BETA12.md) for recovery and service-specific checks.

## Beta.11

See the [operator guide](docs/BETA11.md) for live upgrade steps, the feed sync wizard, signature review, AI connectivity checks and monthly usage.

## Upgrading from beta.9 through beta.13

On a private test guest, take an encrypted VM snapshot. Open **Software updates → Check GitHub** and review the package above. Installation restarts the gateway. After the restart confirm beta.14 on main. Review [tenant migration](docs/TENANT_GATEWAY.md) before delegating access. Restore a matching VM snapshot to revert to beta.9. Older software cannot enforce the new roles.

The gateway now starts background threat feed downloads. Check available storage and outbound access before upgrading. Review [feed behavior](docs/DEVELOPMENT_GATEWAY.md) and [remaining acceptance work](docs/TENANT_GATEWAY.md#resumable-checklist).

## Start testing

1. Read the [installation guide](docs/TEST_INSTALL.md). For a new installation, use a dedicated Ubuntu 24.04 VM and the fresh installation instructions. Keep management access private. Back up existing test guests before making changes.
2. For the Python tools, use the extracted project root and a private environment. Run the following commands on the test workstation.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
PYTHONPATH=. python3 scripts/client_review.py --help
```

3. Choose a workflow below. Record the gateway build, platform and client versions, expected outcome and actual result. Report reproducible issues via [GitHub Issues](https://github.com/agit8or1/pr0tect/issues). Remove addresses, keys, credentials, account details and raw traffic. Follow [SECURITY.md](SECURITY.md) for sensitive reports.

## Test priorities

- **Managed gateway** — Verify the displayed build, RCE catalog and seven-day counts. Create a disabled exact-path rule, enable and disable it on an isolated HTTPS service and check the origin log. Rotate a test certificate and verify both TLS connections.
- **Administration** — Invite a second test administrator. Verify MFA, session revocation and disablement. Use disposable credentials with the opt-in AI and webhook tools.

- **Exchange and RD Gateway** — [Compare direct and proxied outcomes](docs/MANAGED_ROADMAP.md#compare-client-results-with-traffic-counts). Check mailbox readback, discovery and both sync stages. Check reconnect, sessions over one hour and optional UDP separately. Counts alone cannot establish native compatibility.
- **Appliance restore** — [Compare the stopped source and destination](docs/APPLIANCE.md#compare-listener-definitions-during-encrypted-transfer) on Proxmox, Hyper-V or VMware. Verify that restored listeners remain disabled.
- **Firewall leases** — Use isolated OPNsense and pfSense test appliances with dedicated tables. Check rejection, expiry and rollback. [An uncertain addition](docs/MANAGED_ROADMAP.md#uncertain-firewall-additions) can leave an active entry requiring manual review.
- **Inventory** — [Check installed versions](docs/RELEASE_REVIEW.md#compare-a-running-installation-with-this-review-subject) from a trusted Git checkout. The source ZIP lacks Git history.

## Known limits

The downloaded package installed in a temporary VM home and rendered the managed dashboard. Local Chrome checks exercised Settings and the web wizard. API and webhook checks used simulated providers. No paid request or external alert was sent. Verify your provider separately.

Native interoperability, appliance behavior, dedicated capacity testing and independent assessment remain open. See [test readiness](docs/TEST_READINESS.md). Production use is unapproved.
