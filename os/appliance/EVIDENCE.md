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
