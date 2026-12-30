# Download pr0tect OS — Build 25 (lab development)

**[Download the Build 25 installer ISO](https://agit8or1.github.io/pr0tect/)**

Click **Download installer ISO**, then **Save pr0tect-os-25.iso** after SHA-256 verification. The 85,037,056-byte image is delivered as a complete ISO, with no Python, Git checkout or build tools required. See [SHA-256 checksum](SHA256SUMS-25) and [lab public key](lab21.pub).

The public page reconstructs the ISO from [immutable Git media](https://github.com/agit8or1/pr0tect/tree/f3c4ece171ad2e28deabf594ffb14782f4613b1f/os/media), verifies its expected length and digest, and offers the complete file. A standalone GitHub Release attachment is not available through the publishing connection. The optional Build 26 update is not offered publicly.

Use an isolated disposable x86-64 VM with one blank internal disk and two distinct network adapters. Proxmox: choose SeaBIOS (legacy BIOS) or OVMF (UEFI with a separate EFI variables disk without pre-enrolled keys). Put CD/DVD first for installation, detach ISO after verification, then boot from the installed disk. The unsigned media does not support Secure Boot. The installer defaults to the local console and requires explicit Yes; default No does not modify the disk.

Fresh installation is necessary to gain BIOS boot support; a signed update does not replace the bootloader. Build 25 retains the same lab update trust as Build 21; Build 19/20 and earlier have separate trust chains.

After enrollment, option 9 configures WAN/LAN by stable ID, device name or MAC. Choose DHCP or static WAN, configure the LAN address and optional LAN DHCP, then confirm. Option 1 displays actual adapter identities and IPs; option 14 retries primary WAN DHCP if it was unavailable. Option 3 opens private HTTPS management.

[Installation and recovery](../appliance/README.md) · [Test evidence](../appliance/EVIDENCE.md) · [RC1 gates](../RC1.md)

## Archives

[Build 21 ISO (UEFI only)](https://agit8or1.github.io/pr0tect/build21.html) · [Build 19/20](https://agit8or1.github.io/pr0tect/build19.html)
