# pr0tect v0.1.0-beta.32

**Available for isolated testing on [main](https://github.com/agit8or1/pr0tect/tree/main).** The [gateway build](https://github.com/agit8or1/pr0tect/commit/2cb5053d0d193ec9d1cda40c88d93a748a0b2e46) includes the new dashboard and [Settings](docs/SETTINGS.md). The repository also includes companion scripts. Guests on the legacy wizard channel need the [channel migration](docs/TEST_INSTALL.md#existing-installation--upgrade-to-live-service-protection) before the new dashboard appears.

The pinned package SHA-256 is `9e0290adfcd6a7b806f2dac64be827a49a58aba7eb5ba7c8961588f85ff49719`. The package revision precedes the installer and documentation commits by design.

## New in beta.32

[Compare the full CISA catalog](docs/BETA32.md) with network rule references.

## Beta.31

[Available and active checks](docs/BETA31.md) explains zero traffic coverage before connecting an HTTPS route.

## Beta.30

[CVEs with traffic checks](docs/BETA30.md) compares the CVE database with checks on running routes.

## Beta.29

[Traffic coverage](docs/BETA29.md) shows which routes inspect requests and which virtual patches matched.

## Beta.28

[Total signatures and four new mitigations](docs/BETA28.md) shows what each running gateway can inspect.

## Beta.27

[Find CVEs without checks](docs/BETA27.md) and see which affected services need attention.

## Beta.26

[Preview service coverage](docs/BETA26.md) before approving an OWASP update, policy change or rollback.

## Beta.25

[Detection matches](docs/BETA25.md) explains how to distinguish individual detections from score evaluations and request outcomes.

## Beta.24

[Scan rules by service](docs/BETA24.md) shows which checks are configured and how to inspect matching requests.

## Beta.23

[Customers and scan counts](docs/BETA23.md) shows how to organize services and read the new HTTP scan rules total. No configuration migration from beta.22.

## Beta.22

Open **In policy** to inspect how many attack rules fit running HTTPS policies. Check the inventory denominator before interpreting zero findings. [Screenshots and evidence](docs/BETA22.md).

## Beta.21

See [rule coverage by service](docs/BETA21.md). Open **What gets checked?** on the dashboard and inspect an HTTPS service to see its policy limits and retained matches.

## Beta.20

Read [the navigation and AI draft guide](docs/BETA20.md). The sidebar groups tools under Monitor, Protection and Manage. Press Ctrl+K to jump directly to a tool. No database change from beta.19.

## Beta.19

Read [the coverage, lab and recovery guide](docs/BETA19.md) before upgrading. The feed database migrates to version 2. Keep an encrypted snapshot of the complete VM. Check protection gaps and recent KEV changes, test a signed rule in isolation and configure optional HTTPS peer filtering.

## Beta.18

Open [What gets checked?](docs/BETA18.md) on Gateway health. Compare attack-tagged OWASP rules with all loaded conditional rules, view policy levels and see which services use path checks and upload scanning.

## Beta.17

Open [Upload protection](docs/BETA17.md) under Threat Intelligence to set up a local malware signature database and assign HTTPS services. The browser can install the private scanner on Ubuntu 24.04 amd64 without root. Loading the database and enabling a service are separate steps.

## Beta.16

Use [grouped mitigations](docs/BETA16.md) for Confluence, Grafana and Nextcloud. Build an exact-path check for up to eight routes and validate it against your selected CRS package.

## Beta.15

Select **Check & update signatures** on the dashboard or Software updates. Verify the signed release, review added and removed IDs, then approve. The running gateway keeps its existing rules until approval. See [signature updates](docs/UPDATE_CHANNELS.md#signature-updates).

## Beta.14

Use [guided setup](docs/BETA14.md) for services, signed rule previews and AI suggestions. Upgrading the application keeps the current OWASP package and provider settings.

## Beta.13

Add installed versions in **Threat Intelligence → Protection Gaps**. Open **Service findings** to prioritize applicable KEVs, critical issues and missing protections. See [assessment and staging](docs/BETA13.md).

## Beta.12

Open **Threat Intelligence → Schedules** for live synchronization status. The dashboard now highlights recent unmapped CVEs and KEV additions. See the [operator guide](docs/BETA12.md) for recovery and service-specific checks.

## Beta.11

See the [operator guide](docs/BETA11.md) for live upgrade steps, the feed sync wizard, signature review, AI connectivity checks and monthly usage.

## Upgrading from beta.9 through beta.31

On a private test guest, take an encrypted VM snapshot. Open **Updates → Check GitHub** (called **Software updates** on older builds) and review the package above. Installation restarts the gateway. After the restart confirm beta.32 on main. Review [tenant migration](docs/TENANT_GATEWAY.md) before delegating access. Restore a matching VM snapshot to revert to beta.9. Older software cannot enforce the new roles.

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
