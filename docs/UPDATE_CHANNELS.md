# GitHub software updates

Publish **every release, including betas, on main**. Keep work in progress on development or feature branches. The browser compares installed application files with the pinned inventory. Documentation commits alone do not trigger an update.

## Upgrade to v0.1.0-beta.30

**Back up before startup.** The [beta.19 data guide](BETA19.md) covers the intelligence database upgrade and provider key. Older gateway versions require the matching pre-upgrade snapshot.

1. Use a private test clone disconnected from customer traffic. Take an encrypted snapshot of the entire VM. Review [tenant migration](TENANT_GATEWAY.md) and allow space for public intelligence feeds (approximately 2.7 GiB plus temporary files).
2. In beta.9 through beta.29 open **Updates** (previously **Software updates**) and choose **Check GitHub**. Review application revision `2c60e84c0903`. Beta.9 through beta.29 already check main. A reinstall is unnecessary.
3. Choose **Install & restart** during a maintenance window. Active connections will close. Confirm beta.30 on main, verify administrator roles and check each route before delegating access.

The historical beta.10.dev.4 build checks development. For this transition both branches receive the same release. Once upgraded, beta.30 follows main. For older installations see the [installation guide](TEST_INSTALL.md).

**Rollback requires the matching pre-upgrade snapshot.** Beta.9 cannot enforce tenant roles in the migrated SQLite database. Keep signed update requirements intact. This beta relies on GitHub and pinned digests without independent release signatures. It has no production sign-off.

## Maintainer checks

Record the previous main commit and exact candidate commit as shell variables. Check the version, release notes, inventory, installer chain and upgrade instructions. Run the full regression suite and browser tests. Before advancing main run

```sh
python scripts/review_build.py
python scripts/check_published_update.py "$previous_main" "$candidate_tip" --offline
python scripts/check_candidate.py "$previous_main" "$candidate_tip"
```

Fast-forward main after validation. Verify the remote SHA and run

```sh
python scripts/check_published_update.py "$previous_main" "$candidate_tip"
```

For this release also check the dev.4 transition with `python scripts/check_channels.py 278f490bfe5074215552c76a387ba7b772a1466f`. The earlier [channel report](gateway-evidence/channels.json) and browser captures predate beta.30.

## Upgrade status

Starting with beta.11, an animated indicator shows the current installation or rollback step. The gateway checks the selected revision after restart. Reduced motion disables rotation. Earlier clients display their existing progress message until upgraded.

## Signature updates

Software updates and OWASP updates have separate approvals. Upgrading the gateway preserves the selected CRS version. The Ubuntu 3.3.5-2 default inbound pool on the test VM loaded 227 attack-tagged SecRule IDs. A successful feed sync or a new application build can leave that number unchanged.

1. In beta.15 or later, open **Software updates → Check & update signatures**. The same action is on the dashboard and in **Loaded attack signatures**. When the scheduler finds a newer release, the dashboard shows **Update signatures** with its version.
2. Wait for download verification and isolated worker tests. Check the version, changes, policies and exclusions. Beta.26 and later compare the default inventory and the eligible OWASP IDs for each configured HTTPS service. Expand Show IDs to review changes. Check legitimate application traffic on a private clone before approving.
3. Choose **Approve and apply CRS** within five minutes. The gateway repeats its checks, switches the worker pools and reads back the worker versions and dashboard coverage. No software restart is needed. A failed preview leaves the original rules in place.
4. Confirm the CRS version on the dashboard. **Loaded attack signatures** counts distinct attack-tagged SecRule IDs in the ready pools assigned to running HTTPS services, using the default pool when there are none. Policy levels and exclusions can limit enforcement. Without a running HTTPS service, traffic remains uninspected.
5. For ruleset rollback use **Settings → Ruleset management → Preview rollback** and approve the tested previous selection. For VM rollback use the snapshot described above.

The signatures job checks stable releases every six hours by default. It never activates a release or overwrites a manually selected LTS target. Schedule status and manual selections persist separately. This release needs no database migration. Older selections acquire stable discovery metadata on the next successful check.

On the isolated development gateway, signed 4.31.0 raised the default pool to 292 attack signatures. An explicit 4.25.2 LTS trial failed on ModSecurity 3.0.12. Future upstream packages can produce different results. Keep the working version if validation fails. Check the error under Ruleset management, outbound HTTPS, GPG availability and local rule edits.

### Beta.15 validation

On 16 December 2026, 521 of 530 tests passed and nine optional lab checks skipped. Separate fresh install and Chromium settings checks passed. The signed Chromium run verified dashboard activation, worker coverage, a repeat check at the current version, rollback, and a subsequent per-service policy change. The dashboard fit all four desktop test resolutions. Tests used temporary gateway storage and left the systemd service untouched.
