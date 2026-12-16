# GitHub software updates

Publish **every release, including betas, on main**. Keep work in progress on development or feature branches. The browser compares installed application files with the pinned inventory. Documentation commits alone do not trigger an update.

## Upgrade to v0.1.0-beta.12

1. Use a private test clone disconnected from customer traffic. Take an encrypted snapshot of the entire VM. Review [tenant migration](TENANT_GATEWAY.md) and allow space for public intelligence feeds (approximately 2.7 GiB plus temporary files).
2. In beta.9 through beta.11 open **Software updates → Check GitHub**. Review application revision `1898ddc27289`. Beta.9 through beta.11 already check main. A reinstall is unnecessary.
3. Choose **Install & restart** during a maintenance window. Active connections will close. Confirm beta.12 on main, verify administrator roles and check each route before delegating access.

The historical beta.10.dev.4 build checks development. For this transition both branches receive the same release. Once upgraded, beta.12 follows main. For older installations see the [installation guide](TEST_INSTALL.md).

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

For this release also check the dev.4 transition with `python scripts/check_channels.py 278f490bfe5074215552c76a387ba7b772a1466f`. The earlier [channel report](gateway-evidence/channels.json) and browser captures predate beta.12.

## Upgrade status

Starting with beta.11, an animated indicator shows the current installation or rollback step. The gateway checks the selected revision after restart. Reduced motion disables rotation. Earlier clients display their existing progress message until upgraded.
