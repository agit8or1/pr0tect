# Headless VM installation

Use a dedicated Ubuntu 24.04 VM with systemd, a stable private IPv4 address, correct time and outbound HTTPS. The installed dashboard opens on **Web services**. Only the separate Atlas demo uses synthetic traffic and loopback listeners. [Wizard scope and verification](WEB_SERVICES.md) The management page is available from your private network. Do not expose it to the internet. [Full acceptance status](TEST_READINESS.md)

## Find the login page

On the VM console, run `sudo /usr/local/sbin/pr0tect-admin url` if the installed build supports it. This reads the configured private address without accessing accounts or issuing a setup link. The command reports the standard systemd URL even when the service is stopped.

For older installations, use the following read-only checks on the VM.

```sh
sudo sh -c 'address=$(cat /etc/pr0tect/address) && printf "https://%s:8787/\n" "$address"'
systemctl is-active pr0tect.service
```

Open that URL from a workstation with private network access. Verify the dashboard certificate against the VM console. Sign in with the administrator username, password and a fresh authenticator code. If the code was used for enrollment or a previous sign-in, wait for the next code. An empty installation requires the private first-run link. The ordinary login URL cannot claim or reset an administrator account.

## Existing installation · Upgrade to the service wizard

If the older installer is prompting for a workstation address, cancel with Ctrl+C. Run this in an interactive terminal on the VM to update the service and enable browser setup. It never asks for the workstation address.

```bash
(set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 https://raw.githubusercontent.com/agit8or1/pr0tect/37a14c95cdca25df0df6970b365aaf4604e7f32e/scripts/install-service.sh -o "$f"; echo "5c2569f28056c502a27391d229139a6d203ba2d6f184999f2a667e89dcb50931  $f" | sha256sum -c -; sudo bash "$f" --repair)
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
(set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 https://raw.githubusercontent.com/agit8or1/pr0tect/37a14c95cdca25df0df6970b365aaf4604e7f32e/scripts/install-service.sh -o "$f"; echo "5c2569f28056c502a27391d229139a6d203ba2d6f184999f2a667e89dcb50931  $f" | sha256sum -c -; sudo bash "$f")
```

Use the private VM address shown by the installer. Existing network firewalls remain unchanged. Configure any source restrictions after login under **Admin → Security**.

Follow [First administrator](#first-administrator) above. All initial account and authenticator setup happens in the browser.

From your workstation open the HTTPS URL printed by the installer. The one-year certificate is self-signed. Compare its SHA-256 fingerprint to the one printed on the VM before entering credentials. For a mismatch, stop. The service requires HTTPS. A browser on the VM and an SSH tunnel are unnecessary.

## Admin → Security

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

Each operator has administrator rights in the preview. Use `sudo /usr/local/sbin/pr0tect-admin add NAME` for another operator and `sudo /usr/local/sbin/pr0tect-admin disable NAME` to revoke access. Use a new name for recovery. Sign-in requires MFA and locks the account for one minute after five failures. Sessions expire after 15 idle minutes or eight hours. A restart requires a fresh login.

The service starts at boot and restarts after unexpected termination. The dedicated account stores operators and saved wizard services in `/var/lib/pr0tect`. It restores selected monitors, intervals and dependencies after fresh tests. Ports may change. Demo request history, certificates for synthetic services, maintenance windows and temporary rule changes reset. Protect backups of this directory and `/etc/pr0tect`, which contain MFA and TLS secrets. Use `sudo systemctl disable --now pr0tect` to stop automatic startup without deleting data.

## Version and revision history

Select the version below the pr0tect name in the navigation menu. The panel lists the application version, installed Git revision and package SHA-256 when available, the rollback target, local update activity and version notes. On a small screen open the menu first. `python -m pr0tect --version` prints the same version from the matching Python environment.

An update or rollback is **staged** when the next launcher is selected. Activation is recorded only after the candidate starts. If another build starts instead, history shows the revision that actually started. Normal restarts of the same revision do not create duplicate records. The first release with tracking cannot reconstruct earlier installations. Builds predating this feature do not write events.

The service keeps the latest 100 local events in `build-history.sqlite` beside the launcher, outside the replaceable packages. Entries contain UTC time, operation, version when available, revision and package digest. This local operational record is separate from the signed policy history. Source previews and offline exports can show bundled revision notes without an installation record.

## About and hardware planning

On the managed dashboard, choose **About pr0tect → Hardware and capacity**. The resource budgets use visible CPU affinity, memory and cgroup limits rounded down to whole vCPUs and GiB. Offline or insufficient resources are shown explicitly. The portal, JSON API and download examples estimate request rate, payload bandwidth and connection demand with 25% headroom. The bars compare the connection demand to the live HTTP/HTTPS listener limit of 16 admitted clients per service. The existing sizing wizard calculates separate reference gateway test shapes. It does not measure the installed listener, predict actual throughput, or certify non-web forwarding. Choose **Open sizing wizard** to enter your own peak workload.

## GitHub software updates

From dev.16 on an authenticated systemd dashboard, choose **Admin → Software updates → Check GitHub**. Review the revision and package SHA-256 and select **Install update** within three minutes, in the same signed-in session. No terminal code is required. The next launch changes only after the file, dependency, saved-service compatibility and gateway checks succeed. A successful selection requests a graceful restart using the existing systemd restart policy; expect a brief interruption, then reload and sign in again. Verify **Running build**, service status and client traffic. From dev.18, if the update or restart response is unconfirmed, use **Refresh build status** before another update or restart. This only reads the running and next-start metadata: it cannot establish the outcome of the earlier request or select another package. If status is unavailable, retry the read, not the activation. A staged launch with no scheduled restart offers **Restart now**; a scheduled restart hides repeat controls. After sign-in, a different startup than the previous staged revision is shown as a possible fallback, not a successful update. A staged trial has not started yet. Launcher metadata is distinct from file integrity verification. If the next start is unavailable, keep the current service running and inspect the package storage before restarting. If the previous package is unavailable, rollback is hidden but the current dashboard remains available. Use **Review rollback** to switch back to the preceding application version following the same confirmation process. Rollback does not restore data. The UI refuses incompatible builds when saved indicator packs, paused services or custom health paths require support. Manual repair and rollback still require offline compatibility checks. Once a software change is staged, adding services, pausing, resuming, changing the indicator pack, adding rules and changing source controls wait until the next build starts. Monitoring mode and removal remain available. Older builds before dev.16 need their existing terminal-code and restart procedure once to reach the browser-managed update path; the foreground preview retains its local confirmation procedure. Independent signature qualification is still open.

### Startup fallback on systemd

Updates staged by a build that includes the trial launcher use automatic startup fallback. Starting with dev.17, a managed UI rollback also uses a startup trial. It stages a separate verified copy of the stored prior application with its existing runtime, leaving the original historical package unchanged. A legacy target without startup acceptance support is refused. On an authorized service restart, the trial launcher first selects the currently running build for the next start. It then runs the candidate with a 120-second startup deadline. The candidate must bind management and all active saved web listeners, keep intentionally paused listeners inactive, and its installed package must still match the reviewed digest. Only then does it select itself for later starts.

If the trial exits before acceptance or the startup deadline expires, systemd's restart policy launches the build that was running before the change. Confirm the running revision and inspect sanitized unit health before attempting another update or rollback. Keep a separate tested backup. A service port conflict can affect both builds. This mechanism cannot undo database changes, fix an invalid prior launcher or detect a failure after startup acceptance. It does not apply to manual reversals, an older updater's rollback or the foreground demo.

If the GitHub API is unavailable, the updater can compare the published manifest. A cached match cannot establish the latest revision or authorize installation. For DNS, TLS or connectivity errors, check the VM's access to api.github.com, raw.githubusercontent.com and codeload.github.com over HTTPS. For a local integrity mismatch, inspect unexpected changes before repairing. A new review invalidates earlier confirmation tickets.

Only the pr0tect development branch is queried, on demand. The installer pins a fixed build. Subsequent updates trust the GitHub repository and its file table. They lack independent release signatures. Dependency changes require a new compatible installation. Source checkouts, the original foreground demo and offline exports cannot use this update mechanism.

---


## Alternative foreground demo

Use this optional preview to try the dashboard and service wizard. The [full installation hold](TEST_READINESS.md) remains in effect. The demo runs on loopback with fictional data. It cannot protect a live service. Leave DNS, inbound ports and production credentials alone.

## Start the demo

Use a fresh Ubuntu 24.04 VM with a normal user account, curl, outbound HTTPS to GitHub and PyPI, and local port 8787 free. No Docker or other MSP software is required. The script can ask for sudo to install missing Python prerequisites through apt. Run the demo itself as your normal user.

If curl or Python is missing, run this once.

```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates python3 python3-venv
```

Paste this block in Bash. It downloads a fixed installer and verifies the checksum before execution. The installer verifies the [preview file table](https://github.com/agit8or1/pr0tect/blob/fdc1525e13529fc5bd708afb59282857738bdea3/docs/build-subject.json), creates a private Python environment and tests the certificate, proxy and example origin. Allow a few minutes on first use.

```bash
(
  set -e
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 \
    https://raw.githubusercontent.com/agit8or1/pr0tect/fdc1525e13529fc5bd708afb59282857738bdea3/scripts/lab_package.sh -o "$installer"
  echo "0eacb5f96be1420ad3ab3520f897b062cf15af3f63397555b70dae69c6f18a4b  $installer" | sha256sum -c -
  bash "$installer"
)
```

This fixed dashboard preview predates the Exchange policy example. For that example use the current development checkout. Leave the terminal running. On a desktop VM open [the dashboard](http://127.0.0.1:8787). For a headless VM with SSH already available, open a second terminal on your workstation and replace `user` and `VM_IP` below. Keep the tunnel running and open the same link on your workstation.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8787:127.0.0.1:8787 user@VM_IP
```

## Check the wizard

1. Choose **Services → + Add service**. Keep the example values and select **Continue**.
2. Choose **Run tests** with the health path set to `/preview`. Confirm the certificate and routing checks and six workflow passes.
3. Select **Save & start monitor** within two minutes. Under **Service monitors**, run **Test again**, then **Stop**.
4. For a failure check, start a second example with a new ID and select `/redirect`. Expect HTTP 302 and no save action. [Wizard details](SERVICE_WIZARD.md)

Press **Ctrl+C** in the server terminal to stop and discard the session, including added demo services. Stop any tunnel with **Ctrl+C** too. Restart without downloading again using the following command.

```bash
~/.local/share/pr0tect-demo/start
```

If 8787 is busy, use `~/.local/share/pr0tect-demo/start --port 8788` after installation and change both ports in the tunnel and the browser URL. If checksum verification fails, stop and obtain the matching script and digest. To remove the preview, discard the disposable VM or delete only the demo folder at `~/.local/share/pr0tect-demo` after shutdown. System packages installed with apt remain on the guest.

## Two-guest recovery rehearsal

This optional developer check is separate from the dashboard. Use two independently provisioned disposable Ubuntu guests on **each** platform. Record the hypervisor product and version, image source, new VM identifiers, commit, provisioning times and console results privately. Use distinct initialized machine IDs. KVM detection alone cannot identify Proxmox. The operator must verify the actual host and clean provisioning independently.

On both guests, use the same full development checkout with Git and Python 3.12. Stop the dashboard first. From the repository root run the following commands.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
export PYTHONPATH="$PWD"
```

On guest A run the following command. Substitute `hyper-v` or `vmware` for `proxmox` on the other platforms.

```bash
.venv/bin/python scripts/vm_lab.py proxmox create guest.json
```

Transfer only the fictional guest.json to guest B. Read the SHA-256 independently from guest A's console. Replace DIGEST below with that value. Never use the public fixture key for real data.

```bash
.venv/bin/python scripts/vm_lab.py proxmox restore guest.json --sha256 DIGEST
```

Both sides exercise fresh installation, restart and tamper rejection in temporary homes. Expect an inactive, stale restore under authority epoch 2 with no listeners or delivery. The temporary databases are discarded. A guest check does not attest the host, validate live traffic, approve a release or automatically mark F5-01 complete.
