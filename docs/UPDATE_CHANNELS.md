# GitHub software updates · beta.10.dev.4

The update channel follows the installed package. Pressing **Check GitHub** never switches branches. Release installations still check main. A development build with the new updater checks development. A branch change alone does not mean a new package is available. The updater compares the installed file inventory to the package pinned by the branch.

| Installed application | Channel used by that application | Tested result |
|---|---|---|
| 0.1.0-beta.9 · 4c54f5d9667d | main | [Current in Chromium](gateway-evidence/updater-main.png) |
| 0.1.0-beta.10.dev.1 through dev.3 | main | Requires the same one-time transition |
| 0.1.0-beta.10.dev.4 · adad6adad598 | development | [Current in Chromium](gateway-evidence/updater-development.png) |

## Moving a test VM

Use a disposable clone with customer networks disconnected. Preserve the VM snapshot and restrict management access first. See the [one-time installer procedure](TEST_INSTALL.md#one-time-transition-on-a-disposable-vm). It installs system prerequisites and restarts the test instance. Confirm the revision and channel above. Existing release builds cannot discover this preview through their own browser update check. Keep signed release policies intact. An unsigned development preview cannot satisfy a mandatory signed release policy.

**Review rollback** selects an earlier package. It cannot select a preview. To leave the preview, restore the matching offline VM snapshot. Do not mix old application code with a newer tenant account database.

## Verification

The [discovery report](gateway-evidence/channels.json) ran the new resolver over three downloaded package inventories. Its dev.3 row tests whether the new resolver offers dev.4 when supplied the older files. The updater bundled inside dev.3 still queries main. The separate browser captures used the actual beta.9 and dev.4 application code and real GitHub checks. The browser test used disposable state and an isolated management request handler. The installer scripts matched their pins. The beta.9 staging check exercised the existing updater with a local archive and a preselected target. It did not install a release on the systemd gateway.

The existing trust checks, review expiry, session binding and administrator confirmation apply. If GitHub history is unavailable, a cached manifest comparison cannot authorize installation. Recheck connectivity before retrying.

The full dev.4 regression run covered 518 unique cases in three groups. 509 passed, nine optional environment checks were skipped and none failed. The isolated fresh installer, browser settings checks and beta.9 candidate staging also passed.
