# Test pr0tect in a disposable Linux VM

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
