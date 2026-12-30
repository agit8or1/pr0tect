# pr0tect OS | Installation and signed update lab

**Isolated VM only.** This replaces the RAM demonstration for installation testing. It boots a Debian 13 kernel and a minimal custom initramfs. It does not run the Gateway UI, route traffic, inspect packets or implement the production appliance roadmap. Do not replace a firewall, connect a WAN or use any existing disk. Treat access to the VM console and hypervisor as root access.

Build 3 adds an nftables host policy. Console option 5 shows the rules. With maintenance closed, input, output and forwarding default to drop. Opening maintenance permits TCP 8443 from the selected private subnet and established replies on the chosen NIC. Use an isolated VLAN. Forwarding stays disabled. The appliance is still a lab system.

If you already installed the previous lab ISO and kept the same test trust key, use its temporary HTTPS update page to upload pr0tect-3.p0u instead of reinstalling. Snapshot the VM first. For a new installation use the ISO directly.

## Install on a disposable Proxmox VM

1. Verify the ISO and update file against the checksums from your trusted build. Store a copy of the ISO outside the VM.
2. Create a new x86-64 VM using q35, OVMF UEFI, a fresh EFI variables disk without pre-enrolled keys, 2 vCPUs, 2 GiB RAM, a serial port (socket), one new empty VirtIO Block disk (1 GiB or larger, 512-byte sectors) and one VirtIO NIC on an isolated management segment. No other data disks. VirtIO SCSI, SATA disks, BIOS and Secure Boot are unsupported by this installer. Do not change the firmware settings of an existing machine.
3. Attach pr0tect-os-3.iso as a virtual CD. Use serial terminal 0 at 115200 or choose local console at GRUB on each boot. Only serial was exercised in QEMU. The read-only preflight may take a while in software emulation. The installer checks /dev/vda, rejects /dev/vdb and checks that the first 385 MiB are zero. It cannot establish ownership or exclude all other storage types.
4. Check the target size. Typing ERASE vda writes a new partition table and disk image to the first 385 MiB. All other input cancels. Wait for the verification result, then press Enter to shut down. Eject the ISO, put the VirtIO disk first and start the VM. Expect build 3, slot A. No network listener should be active.
5. Use console option 1 to identify the NIC and verify its MAC against the VM configuration. Option 2 runs synthetic policy examples. Option 3 opens a temporary OS maintenance site. Option 4 powers down.

## Update from the appliance UI

Select 3 and type the management NIC name, then an unused private address with prefix on the isolated LAN, for example 192.168.50.10/24. Use another system on that same subnet. No DNS, gateway or Internet access is required. Verify the displayed SHA-256 certificate fingerprint in your browser before entering any credentials. Stop on mismatch. Sign in as admin with the random password printed on the console. Use a private browser session, close it afterwards and protect console recordings. The certificate and password are ephemeral. Reopen from the console if the window expires.

Choose pr0tect-4.p0u in System update. Select Verify, install and restart. Confirm only when ready for VM downtime. The UI accepts one upload per maintenance window. Build 4 is a signed upgrade exercise of the same application with a new version number. These files do not update the independent Gateway, EFI loader or firmware. There is no live public release feed.

GRUB consumes the trial flag before starting the candidate. At the console check the slot and version, then type KEEP within 120 seconds to commit. Anything else requests reboot to the stable slot. If startup hangs before reaching this prompt, reset the disposable VM to boot the stable slot. If the boot record or disk is damaged, restore a known-good snapshot. No hardware watchdog, state migration, verified boot or transactional filesystem recovery is claimed. Take a snapshot before each change. A single FAT boot volume remains a common failure point.

## Security boundaries

The boot partition normally mounts read-only, nodev, nosuid and noexec. The network stays unconfigured until console selection. No SSH, default login, DHCP server, remote shell, forwarding or external AI. IPv6 is disabled for this lab. The init script restricts redirects, kernel pointers, logs, module insertion after boot, unprivileged BPF and kexec. The TLS 1.3 handler drops privileges, sets no_new_privs and checks host, origin, per-session token, credentials, upload size and timeout. The supervisor verifies Ed25519 signatures over the format identifier, monotonic version, lengths and SHA-256 digest before writing the inactive kernel and initramfs. On failure check the console. Never trust an image solely on its filename.

The initial ISO is unsigned. The included test update is tied to this ISO's laboratory public key. The private key is excluded. For your own continuing channel build a fresh ISO with your offline signing key. Do not reuse a demo key or distribute secrets. The signing key authorizes arbitrary kernel and userspace changes. Protect it independently. Disk or console access can subvert this lab image. This is not a secure-boot chain, a network isolation boundary, or a production hardening certification.

## Rebuild

Use a disposable non-root Debian 13 amd64 builder with a readable Debian 13 kernel and matching xz-compressed modules, busybox-static, python3.13-minimal, libpython3.13-minimal, libpython3.13-stdlib, openssl, libssl3t64, libzstd1, libbz2-1.0, liblzma5, libffi8, libc6, libexpat1, zlib1g, grub-common, grub-efi-amd64-bin, nftables, libnftables1, libedit2, libmnl0, libnftnl11, libxtables12, libjansson4, libgmp10, libtinfo6, libbsd0, libmd0, xz-utils, cpio, mtools and xorriso. Review package security updates and licensing before each build. From the repository root use a protected directory outside the checkout for the key.

    umask 077
    export SIGNING_KEY="$HOME/protect-lab-signing.pem"
    test ! -e "$SIGNING_KEY" && openssl genpkey -algorithm Ed25519 -out "$SIGNING_KEY"
    export KERNEL=/boot/vmlinuz-6.12.117+deb13-amd64
    export STDLIST="$(mktemp)"
    dpkg-query -L libpython3.13-minimal libpython3.13-stdlib > "$STDLIST"
    bash os/appliance/build.sh

Replace KERNEL with your actual supported kernel path. PREFIX may point to a tree of extracted authenticated Debian packages. The build emits the installer, initial bundle and test update in os/dist. To sign the next independently reviewed image use the same key and an increasing version.

    UPDATE_VERSION=5 bash os/appliance/build.sh

Run python3 os/appliance/smoke.py with pexpect, QEMU x86, SeaBIOS and OVMF installed for a disposable software-emulated VM test. Set LAB_PORT for another loopback port, QEMU_DATA and OVMF for custom firmware paths. This test never targets a physical drive.
