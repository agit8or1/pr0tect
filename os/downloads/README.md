# Download pr0tect OS — Build 21 (lab development)

**[Download the Build 21 installer ISO](https://agit8or1.github.io/pr0tect/)**

Click **Download installer ISO**, then **Save pr0tect-os-21.iso** after the SHA-256 check. The 84,008,960-byte image is delivered as a complete ISO, with no Python, build tools or checkout required. See [SHA-256 checksum](SHA256SUMS-21) and [lab public key](lab21.pub).

Fresh install only: use a new lab disk. Build 21 has a different lab signing key from Build 19/20, so the earlier systems cannot accept its updates. The final Build 21 ISO includes the refreshed installer/console/web UI, local-console default, DHCP/static WAN and private LAN setup, and restricted read-only QEMU guest discovery. See [actual test evidence](../appliance/EVIDENCE.md).

The public page reconstructs the ISO from [immutable Git media](https://github.com/agit8or1/pr0tect/tree/0bde3412d7dafcdcb3fade94ddfaef7bae495c66/os/media), verifies its expected length and digest, and offers the complete file. A standalone GitHub Release attachment is not available through the publishing connection. The optional Build 22 update is not offered on this page.

Use an isolated disposable x86-64 UEFI VM with a blank disk and two network adapters. Proxmox: OVMF (UEFI), q35, EFI disk, CD/DVD first for installation, then detach ISO and boot the installed disk. Legacy SeaBIOS and Secure Boot are not supported by the unsigned lab media. Do not change existing host or production protections. The install requires explicit Yes and an eligible blank disk; default No does not modify the disk.

[Installation and recovery](../appliance/README.md) · [RC1 gates](../RC1.md)

## Archived Build 19/20

[Historical download page](https://agit8or1.github.io/pr0tect/build19.html). The former [checksum](SHA256SUMS-19) and [lab key](lab19.pub) remain valid only for Build 19/20. Earlier trust chains cannot be mixed. [Historical Build 17 files](get17.html) remain available.

