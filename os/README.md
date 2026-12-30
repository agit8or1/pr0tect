# pr0tect OS

## Build 17 — isolated field pilot

- [ISO, signed lab update bundle and management tools](media/README.md)
- [Installation, configuration migration and test instructions](appliance/README.md)
- [Roadmap](ROADMAP.md)

The ISO uses unsigned UEFI boot media. The update bundle uses a development signing key and local state is unencrypted. Physical deployment, production signing and independent security review are outstanding. Keep testing isolated from real traffic and credentials.

## Historical M01 offline engineering preview

[Roadmap](ROADMAP.md) · [Build input checksums](inputs.sha256)

This is a Debian 13 kernel with a custom minimal initramfs for the M01 boot experiment. It runs from RAM. It has no installer, persistence, network service, enforced policy, active AI, gateway runtime or signature loader. It cannot protect a network. Do not use for production. All decisions are synthetic and printed to the console. Never treat the demo input format as validated inventory.

## Evaluate

Use an isolated disposable x86-64 VM with 512 MiB or more RAM, no NIC and no disk. Attach pr0tect-lab-amd64.iso as an optical drive. Use BIOS or UEFI without Secure Boot in that lab VM. Choose local display or the second GRUB entry for serial port 0 at 115200. Select 1 for PCI IDs and memory, 2 for the synthetic rule preview, 3 for forwarding flags (both should be zero), 4 to power off. Remove the ISO to discard the experiment. No credentials needed. Only trusted local operators should have console access.

## Build and test

Use a clean disposable Debian 13 amd64 builder with linux-image-amd64, busybox-static, python3.13-minimal, libpython3.13-minimal, grub-common, grub-pc-bin, grub-efi-amd64-bin, cpio, gzip, xorriso and mtools. The test needs python3-pexpect, qemu-system-x86, seabios and ovmf. Check package signatures using Debian archive tooling. From the project root run as an ordinary user with KERNEL set to the exact absolute path of a readable Debian amd64 vmlinuz file.

    python3 -m unittest discover -s os
    bash os/build.sh
    python3 os/boot_test.py
    (cd os/dist && sha256sum -c SHA256SUMS)

PREFIX and PY_LIST support extracted packages instead of a system install. PY_LIST must contain absolute package member paths from libpython3.13-minimal. Only use trusted package trees. QEMU_DATA optionally points to a combined SeaBIOS/QEMU firmware directory. The checksums identify the .deb files used in this experiment. Retrieve matching Debian packages through a signed archive or snapshot. These are evidence, not enforced build locks. Image timestamps are not normalized yet.

## Evidence and remaining work

Base ce50b67d6a7d5ab6186c8724712a5402a8b7cbd8. Debian trixie 13.8 archive metadata checked with sqv and packages checked against the SHA256 index. Kernel 6.12.117+deb13-amd64. Lab ISO SHA256 e021b665815ce131ac94f76e4684de00505671394d969bf37cb642c00d202147.

QEMU TCG q35 with no network or guest disk passed SeaBIOS and OVMF serial tests for boot, demo, both forwarding flags and shutdown. Three preview tests passed. Eight existing test_baseline and test_firewall cases passed with available Debian Python dependencies. Full pinned suite, Secure Boot, physical USB, local video interaction, Proxmox, hardware compatibility, SBOM, reproducibility, provenance, independent security and license review remain pending. No release signing. No Debian package changes on the host or changes to gateway runtime.

M00 and M01 are partial. Next integrate canonical roadmap evidence, verify inventory provenance and completeness, add persisted audit and authenticated simulation UI, validate local console and complete release input locking before advancing. Follow the offline install and independent recovery gates in M02 before any inline experiments. Never infer absence from unverified observations. M02-M12 remain open.
