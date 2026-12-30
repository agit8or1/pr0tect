# Installation and update evidence

Lab only. Debian trixie 13.8 distribution index, kernel 6.12.117+deb13-amd64. See inputs.sha256 for the downloaded build/test package inventory, including optional tools. This records inputs and is not a complete runtime SBOM. No private keys are included.

| Artifact | SHA-256 |
| --- | --- |
| pr0tect-setup.iso | 9c1f92b1de3cf201e0e9170744c37b73bd52a655b8bacbc9da836fe147a10737 |
| pr0tect-2.p0u | cc5901ceae132c55760a0c5ae274812bf79f687d2d1ad20109ed8d7d624754d6 |
| Test verification key, DER SPKI | e57700455236279b57d0e1ac65910f86c74549f39d5215d47461686844989c31 |

## Observed in isolated QEMU TCG

- Q35, 1536 MiB, OVMF, VirtIO Block 1 GiB, serial, restricted user networking and a loopback port forward.
- Booted the installer from the virtual optical drive. Confirmed a new disk from the console. Installer reread and verified the written image. Booted that disk without the ISO on build 1.
- Console-selected private interface, matched the temporary certificate fingerprint and authenticated to the HTTPS page. Used an HTTP client to submit the same binary and headers as the page. Verified signed build 2 upload, reboot and trial start.
- Declined a trial and observed build 1 on the next boot in a separate VM. Confirmed invalid credentials return 401, missing CSRF token returns 403, invalid signature returns 400 and same-version upload returns 400. Rejection left build 1 available.
- These checks ran as separate VM scenarios. The combined smoke.py consolidates them for future regression testing.
- On the clean installation, confirmed KEEP at the serial console. After power-off and a fresh boot the console reported build 2, slot B, stable B.

## Remaining gates

Physical and Proxmox testing, browser interaction, interrupted disk writes, recovery after unbootable kernel or damaged EFI, Secure Boot and verified root, key lifecycle, security update tracking, independent review, release signing, persistent appliance configuration and actual inline firewall services are pending. No production or field credit.

## Build 3 · host firewall

New artifacts built from the same Debian 13.8 index with nftables dependencies recorded in inputs.sha256. The standalone installer and the maintenance update use the same kernel and initramfs. The ISO includes a bootloader. The signed .p0u updates leave the installed EFI loader in place.

    53fa1f66558836ae9f6a0fe3d4f0de35c75d333393861850eb980686c828bf09  pr0tect-os-3.iso
    be62f7f9a488b4522f524417c5adf697ba149bc69cbed3dab57b04a029f2f996  pr0tect-3.p0u
    89beb40b0079bf02b7608c53c1fbf38ca25f3aedc4dfc32090851349010327ba  pr0tect-4.p0u

QEMU q35 with OVMF, a 1 GiB VirtIO Block disk, serial console and restricted user networking. Fresh installation passed readback verification. On a separate copy of an existing build 2 VM, exercised a certificate-pinned authenticated HTTPS update to build 3 and confirmed the trial boot from slot A. Console option 5 displayed the input, forward and output chains with drop policies. Synthetic preview tests passed (three cases). This is a management-plane policy only. No inline traffic or throughput claims.

After the fresh installation, booted from disk without the ISO, verified all three policies, retrieved the HTTPS page, uploaded signed test build 4 via HTTP client and committed the trial in slot B. No graphical browser or physical hardware testing.
