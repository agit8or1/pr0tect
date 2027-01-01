# Build 40 — qualified unsigned development ISO (not RC1)

January 1, 2027 UTC. All eight required exact-image qualification workflows passed.

- [ISO artifact](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411891732) · [SHA256SUMS](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411448564) · [Permanent download index](../downloads/README.md). Artifacts require GitHub sign-in and expire April 1, 2027 UTC. Permanent publication failed at GitHub release creation (HTTP 403) in [run 53174363745](https://github.com/agit8or1/pr0tect/actions/runs/53174363745). The initial version-specific publisher-test failure was corrected; all five publication tests passed on the retry, which independently checked the candidate before release creation was refused. Build 38 remains the permanent fallback. No permission changes or bypass attempted.
- 1,039,859,712 bytes; SHA-256: `4d736bf839c5bb17592a3c12162095e1f4b1259f396868eab1832a48c75c87d9`.
- Exact runtime source [2f3c573](https://github.com/agit8or1/pr0tect/commit/2f3c5731faeac71ba552db7ec1f788787428af36), additional qualification harness [425b802](https://github.com/agit8or1/pr0tect/commit/425b802a13002e0fca705e3901d72eed4322efc2). Derived from the exact Build 38 ISO; dashboard.html, ui.py and version replaced, all other initramfs entries including update trust unchanged. Not a clean full-source rebuild.

| Evidence | Observed result |
| --- | --- |
| [Build and installed HTTPS/UI](https://github.com/agit8or1/pr0tect/actions/runs/53162988380) | 53 source tests and five additional browser-suite tests passed; BIOS and non-Secure-Boot UEFI optical installs, disk readback, TLS 1.2 authenticated API/login, TLS 1.3 and legacy/CBC-only rejection, console diagnostics, Chromium desktop/mobile, management-only review guard, read-only QEMU guest agent. |
| [Independent download](https://github.com/agit8or1/pr0tect/actions/runs/53164997682) | Exact ISO and checksum independently downloaded and verified; embedded dashboard and TLS source matched; inherited trust unchanged. |
| [Network](https://github.com/agit8or1/pr0tect/actions/runs/53164997672) | Both firmware modes: real dual-NIC MAC-based DHCP, static addressing, rollback and cold boot persistence. |
| [Traffic](https://github.com/agit8or1/pr0tect/actions/runs/53164997730) | Both: default deny, NAT TCP receipts, blacklist observe/block counters and restored allow. |
| [Default VGA](https://github.com/agit8or1/pr0tect/actions/runs/53164997751) | Both: default install, enrollment, keyboard/menu, NIC inventory, cancelled setup and clean shutdown. |
| [Invalid update](https://github.com/agit8or1/pr0tect/actions/runs/53164997689) | Both: well-formed invalid signature rejected; boot record, kernel, initrd and inactive directory unchanged. |
| [Report lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53164997934) | Both: private metadata import, origin/role rejection, conflict handling and cold boot persistence. |
| [Disk safety](https://github.com/agit8or1/pr0tect/actions/runs/53164997701) | All eight cases passed: default cancellation, explicit No, nonblank head and tail on both firmware modes, complete target hashes unchanged. |

[Actual installed UI screenshots](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18410374911). Windows 10 and 11 native Schannel and Edge/Chrome target-OS tests remain open; the installed TLS tests used Linux clients. Full appliance-managed feed sync, GeoIP/IPS, VPN interoperability, operator redesign, hardware/Secure Boot, signed upgrade and all remaining RC1 gates are not complete.

Use only an isolated disposable blank lab disk. No compatible signed .p0u; do not overwrite existing installations, disable security settings, or change update trust. No stable or production release.
