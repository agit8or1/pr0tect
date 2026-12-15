# pr0tect v0.1.0-beta.1

This beta invites testing on isolated systems. The gateway remains pinned to `aabeff24ba7c0e6729f75ca548157e9473cc6827`. The new tools ship in this source archive. The dashboard updater will not install them. Existing installations on that revision can stay in place.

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

- **Exchange and RD Gateway** — [Compare direct and proxied outcomes](docs/MANAGED_ROADMAP.md#compare-client-results-with-traffic-counts). Check mailbox readback, discovery and both sync stages. Check reconnect, sessions over one hour and optional UDP separately. Counts alone cannot establish native compatibility.
- **Appliance restore** — [Compare the stopped source and destination](docs/APPLIANCE.md#compare-listener-definitions-during-encrypted-transfer) on Proxmox, Hyper-V or VMware. Verify that restored listeners remain disabled.
- **Firewall leases** — Use isolated OPNsense and pfSense test appliances with dedicated tables. Check rejection, expiry and rollback. [An uncertain addition](docs/MANAGED_ROADMAP.md#uncertain-firewall-additions) can leave an active entry requiring manual review.
- **Inventory** — [Check installed versions](docs/RELEASE_REVIEW.md#compare-a-running-installation-with-this-review-subject) from a trusted Git checkout. The source ZIP lacks Git history.

## Known limits

The local regression run passed 439 tests and skipped eight opt-in or disposable-host checks. A subsequent focused run passed 36 tests. Local relay and worker recovery exercises do not establish native interoperability or multi-host capacity. A worker interruption may leave an audit gap. Independent release review, platform field checks, separate-host capacity testing and a 40-vCPU trial remain outstanding. Production use is unapproved.
