# Headless VM provisioning

Use this procedure on disposable, isolated guests for F5-01. Existing gateways keep their current installation. This process creates a small **configuration CD** for a fresh Ubuntu 24.04 cloud image. The image must already support NoCloud, SSH public-key access and systemd. The CD contains no operating system.

## Prepare one VM

Use a new guest disk, one stable private IPv4 address via DHCP reservation, a private management network and outbound HTTPS. Keep port 8787 and SSH reachable only from trusted management clients. Have a hypervisor console available before boot. Do not attach another cloud-init drive or configure competing guest customization.

From a trusted checkout of the development branch, run these commands on a Linux build workstation with Python 3.12 and an existing Ed25519 SSH key pair. Use only the **public** file ending in `.pub`. The media creator strips the comment. It never needs the private key.

```bash
envdir=$(mktemp -d)
python3 -m venv "$envdir"
source "$envdir/bin/activate"
python -m pip install --only-binary=:all: --require-hashes -r scripts/media-requirements.txt
python scripts/appliance_config.py proxmox --ssh-public-key "$HOME/.ssh/id_ed25519.pub" --iso "$HOME/pr0tect-seed.iso"
```

Choose one platform argument per guest. Use a different output filename for every build. The generator refuses to overwrite an existing file, reads both configuration files back from the ISO and prints its SHA-256. Keep the ISO private because replacing the authorized key or startup script grants control of the guest. Verify the digest again after transferring the media.

| Argument | Guest preparation | Expected guest family |
| --- | --- | --- |
| `proxmox` | Import the Ubuntu cloud disk and attach the ISO as a CD/DVD drive. Omit the separate Proxmox cloud-init drive. | KVM |
| `hyper-v` | Use an Ubuntu cloud disk prepared for a Generation 2 guest. Add the ISO to its virtual DVD drive. | Microsoft |
| `vmware` | Use an Ubuntu cloud disk prepared for the guest. Attach the ISO as connected at power on. | VMware |

Boot from the Ubuntu disk with the configuration CD attached. Use separate source and recovery VMs for each platform. Retain the host inventory privately because KVM detection alone cannot distinguish Proxmox from other KVM hosts.

## Verify before enrollment

Connect over the private network with the Ubuntu image's default account and the matching SSH key. Confirm the SSH host fingerprint through the VM console. The installer checks the virtualization family and pinned download, installs the service and runs the fresh check automatically.

```bash
sudo cloud-init status --wait
sudo -u pr0tect /usr/bin/python3 -I /usr/local/sbin/pr0tect-guest-check fresh
```

If cloud-init fails, review `/var/log/cloud-init-output.log` and `/var/log/pr0tect-install.log` privately. Do not publish either log. Check the VM's address, time, DNS and outbound access. Never rerun first-boot provisioning over an occupied guest.

Reboot the disposable guest once before creating listeners. After it returns, run the following check.

```bash
sudo -u pr0tect /usr/bin/python3 -I /usr/local/sbin/pr0tect-guest-check reboot
```

The check requires a different boot ID, a service enabled at boot and currently active under the expected account, an exact match to the original application inventory, verified HTTPS, the expected running revision and HTTP 401 on an anonymous state request. A subsequent software upgrade intentionally fails the original media check. Neither fresh nor reboot mode accepts existing listeners.

For web enrollment use the private console commands below. Compare the fingerprint before entering credentials. The link contains a single-use secret. Keep it off shared screens and out of tickets.

```bash
sudo openssl x509 -in /etc/pr0tect/dashboard.crt -noout -fingerprint -sha256
sudo /usr/local/sbin/pr0tect-admin setup-link
```

## Verify recovery on a separate VM

Follow the [encrypted transfer procedure](MANAGED_ROADMAP.md#provisioning-and-encrypted-transfer--f5-01) using a new guest on the same build. After starting the destination service and before enabling any listeners, use the exact number printed by the restore command. The example assumes two listeners.

```bash
sudo -u pr0tect /usr/bin/python3 -I /usr/local/sbin/pr0tect-guest-check restored --count 2
```

The checker requires disabled definitions, unique ports, private file ownership and permissions, and no bound UDP or listening TCP socket on those ports. A port conflict fails the check even if another process owns the port. Compare the restored definitions in **Protected services** with the source and confirm their origin checks individually. Revalidate policy, certificate identity, permitted and denied traffic before any cutover. Listener transfer excludes management accounts and history. Use the [full backup procedure](OPERATIONS.md#back-up-and-restore) for disaster recovery.

Retain the JSON results for each platform privately. Reports omit addresses, operator identities, service names and keys. Local media tests and these guest checks alone cannot establish hypervisor acceptance or approve production use.

### Compare listener definitions during encrypted transfer

Use matching copies of the updated guest checker. Newly generated media includes it. Existing guests can use a separately verified, administrator-installed copy. These optional checks require private consoles, the service account and a stopped service on both guests. Run them within the maintenance window above.

1. After backup and before restarting the source, generate a one-time comparison key with `openssl rand -hex 32` on a private console. Keep it separate from the transfer passphrase and the archive.
2. Run `sudo -u pr0tect /usr/bin/python3 -I /usr/local/sbin/pr0tect-guest-check source --count 2` with the actual count. Enter the key at the hidden prompt. Retain the source tag privately.
3. After restore and before starting the destination, run the same command with `compare` in place of `source`. Enter the key and source tag. If the check fails, leave the destination inactive and reconcile the definitions and port use.
4. Discard the one-time key. Continue with the running guest check in restored mode.

The keyed digest covers all persisted fields including policy, certificate material and restrictions. It normalizes JSON formatting and the enabled flag because the destination must be inactive. The comparison does not test origin reachability, validate the hypervisor or cover settings excluded from the transfer.
