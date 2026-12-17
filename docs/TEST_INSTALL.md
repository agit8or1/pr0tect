# Standalone gateway installation

Optional [local malware scanning](BETA17.md) requires additional memory and disk space. Review [grouped mitigation upgrade and rollback](BETA16.md) before enabling new rules. After installation see [service setup and signature upgrades](BETA14.md).

> **Tenant gateway guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

> **Beta.27 for isolated testing.** Use a dedicated test guest. Schedule downtime and take an encrypted VM snapshot before upgrading. The gateway starts background feed downloads. Leave space for the advisory index, revisions and staging files.

[Full deployment and operations guide](OPERATIONS.md) · [Firewall and NAT](OPERATIONS.md#configure-the-firewall) · [Fresh install](#fresh-install-and-enrollment)

Use a dedicated Ubuntu 24.04 VM with systemd, a stable private IPv4 address, correct time and outbound HTTPS. The service opens **Dashboard** after login. [Add and test a real HTTPS or TLS service](LIVE_SERVICES.md). Live listeners are opt-in. The installed app does not start the synthetic lab. Fresh installations use the pinned installer to add Git, ModSecurity, OWASP CRS and Certbot. The Certbot timer is enabled. [Check metrics, protocol support and certificate enrollment](PROTECTION.md). The management page is available from your private network. Do not expose it to the internet. [Full acceptance status](TEST_READINESS.md)

For new cloud-image guests, see [headless VM provisioning and reboot checks](APPLIANCE.md).

## Existing installation · Upgrade to live service protection

### One-time transition on a disposable VM

**Back up before startup.** The [beta.19 data guide](BETA19.md) covers the intelligence database upgrade and provider key. Older gateway versions require the matching pre-upgrade snapshot.

Beta.9 through beta.26 already follow main. Open **Updates → Check GitHub** (called **Software updates** on older builds). Review and install beta.27 when ready. The dev.4 preview follows development for this transition. After upgrading, verify **v0.1.0-beta.27 · 2c27381594ce** and **agit8or1/pr0tect · main**. Check service health, routing, certificates and customer assignments. No reinstall is needed for a working beta.9 updater.

Use the following repair procedure only for a legacy guest that cannot use the normal updater. It installs prerequisites and restarts the service. Keep management access private and retain console access. Never remove a signed update policy to install this beta.

```bash
(set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 https://raw.githubusercontent.com/agit8or1/pr0tect/91c9a15be643ad95b6a61c5046ae942d7d655814/scripts/install-service.sh -o "$f"; echo "86a93a27f6c3e22b9c7053d4d8f44716d950ff99133f30eb943991dfe1d59730  $f" | sha256sum -c -; sudo bash "$f" --repair)
```

The repair removes the legacy client restriction. Every source that can reach HTTPS on the VM address and port 8787 can load the login page by default. Password and authenticator code remain required. Existing Admin security policies, accounts, certificates and saved monitors are preserved. The service restarts and checks the setup or sign-in page and unauthenticated API denial. If startup verification fails it tries to restore the previous launcher.

## First administrator

1. Check the certificate fingerprint against the VM console. Open the **full private link** ending in `/setup#setup=…` on your workstation. Keep it private. Anyone with this link and network access could claim an empty installation. The link expires in one hour. If it expires or is lost, rerun repair to replace it.
2. If you see the old login form, open the full link in a new private window. Older links ending in `/#setup=…` can leave an existing tab on the previous login screen. On **Set up pr0tect**, you can also paste the portion after `#setup=` if your browser dropped it. Choose your dashboard username and a unique password of 15–256 characters in the browser. These are separate from your Ubuntu credentials.
3. Add an account in your authenticator app. Scan the QR code in the browser or expand **Enter a setup key instead**. Enter the six digits the app now shows and select **Create account and sign in**. This opens the dashboard immediately.
4. Bookmark the plain HTTPS address without the setup fragment. Future sign-ins require your password and a fresh authenticator code.

If there is already an account, repair preserves it and leaves setup closed, even if it is disabled. Never share setup links, QR images, keys or codes.

## Lost access to an existing account

If you lost access to an enrolled account, create a separate administrator from the VM console. No reinstall is required.

```bash
sudo /usr/local/sbin/pr0tect-admin add administrator
```

Choose a unique password of at least 15 characters. In your authenticator, add an account by entering the displayed key manually. Select time-based codes, SHA1, six digits and a 30-second period. Enter the current code on the VM, then wait for the next code to sign in as `administrator`. If that account already exists, use another unused name. Verify the new login before disabling any lost account. Never paste the enrollment key or codes into a ticket or chat.

## Fresh install and enrollment

Stop any old foreground demo with Ctrl+C. On a fresh VM with curl and sudo, paste this one line. The installer automatically selects a single active private IPv4 address. If more than one is available, use `ip -br -4 address` locally and supply the chosen address immediately after `sudo bash "$f"` in the command.

```bash
(set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 https://raw.githubusercontent.com/agit8or1/pr0tect/91c9a15be643ad95b6a61c5046ae942d7d655814/scripts/install-service.sh -o "$f"; echo "86a93a27f6c3e22b9c7053d4d8f44716d950ff99133f30eb943991dfe1d59730  $f" | sha256sum -c -; sudo bash "$f")
```

Use the private VM address shown by the installer. Existing network firewalls remain unchanged. Configure any source restrictions after login under **Admin security**.

Follow [First administrator](#first-administrator) above. All initial account and authenticator setup happens in the browser.

From your workstation open the HTTPS URL printed by the installer. The one-year certificate is self-signed. Compare its SHA-256 fingerprint to the one printed on the VM before entering credentials. For a mismatch, stop. The service requires HTTPS. A browser on the VM and an SSH tunnel are unnecessary.

## Admin security

These controls govern the management dashboard. The default is empty IP lists and GeoIP off. Use **Block** to deny specific IPv4 addresses or networks. **Allow only** restricts access to the listed sources when populated. Denials take priority. The server uses the direct connection address and ignores forwarded headers. Review VPN and NAT routing before saving. The server refuses changes that would block the current browser.

GeoIP needs local country data. Paste mappings into the UI or provide a UTF-8 file at `/etc/pr0tect/geoip.csv` readable by the service user, then restart the service. Use IPv4 network and two-letter country code per line with a comma between them. The optional header is `network,country`. File limits are 32 MiB and 750,000 lines. The most specific prefix wins, with the UI mapping winning ties. Select country allow or block mode, then choose how to treat unknown addresses. Unmapped addresses are allowed by default. No database is bundled and no client addresses are sent to an external lookup service.

Set an idle timeout, view denied request counts or revoke other sessions from the same page. For emergency recovery after losing access, a VM administrator can move `/var/lib/pr0tect/security.json` to a protected backup and restart pr0tect. That resets network and session settings, leaving MFA in place.

## Operations

```bash
sudo systemctl is-enabled pr0tect
sudo systemctl status pr0tect --no-pager
sudo journalctl -u pr0tect -n 40 --no-pager
sudo openssl x509 -in /etc/pr0tect/dashboard.crt -noout -fingerprint -sha256
```

Each operator has administrator rights. Use `sudo /usr/local/sbin/pr0tect-admin add NAME` for another operator and `sudo /usr/local/sbin/pr0tect-admin disable NAME` to revoke access. Use a new name for recovery. Sign-in requires MFA and locks the account for one minute after five failures. Sessions expire after 60 idle minutes by default or eight hours from sign-in. Saved idle limits are preserved. Choose 5, 15, 30, 60, 120 or 240 minutes under Settings → Users & sessions → Session settings. Keyboard, pointer and wheel activity renews idle time. Automatic dashboard polling does not. A restart requires a fresh login.

The service starts at boot. Account state, listener settings and private keys are under `/var/lib/pr0tect`. Protect this directory and `/etc/pr0tect`. The active gateway restores enabled listeners. Legacy synthetic monitors are left on disk and never loaded. See [backup and recovery](OPERATIONS.md#back-up-and-restore).

## Version and revision history

The managed dashboard shows the version in the sidebar. Open **Software updates** for the running revision and a separate [signature update](UPDATE_CHANNELS.md#signature-updates) action. In the separate lab, the version button opens release notes.

An update or rollback is **staged** when the next launcher is selected. Activation is recorded only after the candidate starts. If another build starts instead, history shows the revision that actually started. Normal restarts of the same revision do not create duplicate records. The first release with tracking cannot reconstruct earlier installations. Builds predating this feature do not write events.

The service keeps the latest 100 local events in `build-history.sqlite` beside the launcher, outside the replaceable packages. Entries contain UTC time, operation, version when available, revision and package digest. This local operational record is separate from the signed policy history. Source previews and offline exports can show bundled revision notes without an installation record.

## GitHub software updates

In **Updates → Check GitHub** (called **Software updates** on older builds), review the revision and package SHA-256 before you proceed. Schedule downtime. Restarting disconnects clients, resets listener counters and ends admin sessions.

- **If the form asks for a terminal code** (including build `1067cf3650`), run the command below *after* checking GitHub. Match the revision and enter the 12-character code in **Install update** within three minutes. Keep this code private. Once the UI confirms selection, run `sudo systemctl restart pr0tect` and reload. This one transition uses the updater already installed on your VM.

```bash
sudo journalctl -u pr0tect -n 30 --no-pager -o cat | grep 'one-time code' | tail -1
```

- **If the form asks for your password**, enter your own admin password and a fresh six-digit authenticator code within three minutes. This applies to transitional build `eb438f2c80`.
- **Current version** — choose **Install & restart** within three minutes of reviewing the build. The current admin session authorizes the selected build. No terminal code or extra password prompt is needed. The service tests the package and WAF worker, selects the new launcher and exits. The installed systemd unit restarts it. The browser waits up to 90 seconds for the reviewed revision, then returns to sign-in. Check **Dashboard** and test your listeners. If verification times out, confirm the running revision and check `sudo systemctl status pr0tect` before retrying.
- **Review rollback** uses the same confirmation process when a previous build is available. It switches application code only. If the UI cannot start, use the pinned repair command and inspect the service journal locally.

The updater checks github.com via Git HTTPS first. If both Git and the GitHub API are unavailable, the updater can compare the published manifest. A cached match cannot establish the latest revision or authorize installation. For DNS, TLS or connectivity errors, check the VM's access to api.github.com, raw.githubusercontent.com and codeload.github.com over HTTPS. For a local integrity mismatch, inspect unexpected changes before repairing. A new review invalidates earlier confirmation codes.

Every release checks `main` on demand. Only the historical dev.4 preview checks `development`. The installer pins a fixed build. By default, subsequent updates trust GitHub and the pinned file table. [Signed web updates](RELEASE_REVIEW.md#signed-web-updates) can require separate publisher and reviewer signatures. No independently signed release is available yet. Changed pinned Python wheels are staged in a separate environment. New host packages or migration from another channel require the VM installer. Source checkouts, the original foreground demo and offline exports cannot use this update mechanism.

## Two-guest recovery rehearsal

For the offline exercises and foreground demo only, see the [separate lab instructions](FOREGROUND_LAB.md#two-guest-recovery-rehearsal). For the installed service use [backup and restore](OPERATIONS.md#back-up-and-restore).

## Startup fallback on systemd

Starting with beta.2, a newly staged systemd update uses a trial launcher. It selects the previous launcher before attempting the candidate. The candidate has 120 seconds to start the authenticated dashboard, restore listeners without reported errors and verify its package. Only then does it select its own launcher for the next start. A failed candidate leaves the previous launcher selected for the next service start. Check service status and admin history from the private console. This does not revert settings or replace a VM backup. Keep the console available throughout upgrades.

## Find the login page

On the installed beta.2 VM run `sudo pr0tect-admin url` to display the management URL. Use a private network and verify the management certificate before signing in.
