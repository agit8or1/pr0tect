# Download pr0tect OS — lab development

<!-- BEGIN VERIFIED DEVELOPMENT DOWNLOAD -->
## Latest verified development ISO — Build 43

**[Download pr0tect-os-43.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/pr0tect-os-43.iso)** · [SHA256SUMS-43](https://github.com/agit8or1/pr0tect/releases/download/os-build-43/SHA256SUMS-43) · [Release and test evidence](https://github.com/agit8or1/pr0tect/releases/tag/os-build-43)

Size: 1,113,653,248 bytes. SHA-256: `161622c2ae34308a09f2d2fc00515b07ca3efb94b240fc09c6bb69609fbec157`.

Unsigned development installer; isolated disposable blank lab disks only. Not RC1, production, or an in-place update. Runtime update signature verification remains mandatory.
<!-- END VERIFIED DEVELOPMENT DOWNLOAD -->

## Permanent development release publication

[GitHub development releases](https://github.com/agit8or1/pr0tect/releases) · [Current qualification manifest](development-release.json). Each verified ISO should be published as a versioned **prerelease**, with the original SHA256SUMS asset. The [publication workflow](https://github.com/agit8or1/pr0tect/blob/dev/rc1-operator-experience-33/.github/workflows/publish-development-iso.yml) runs when the exact candidate manifest changes. It verifies eight required successful runs, the source, both original artifacts and the uploaded release asset digests before clearing the draft flag. A failed check leaves the prior download available; never replace an existing ISO or publish an unsigned update package. The download index below links the permanent release once confirmed, retaining the temporary artifact as fallback. On every future build update the manifest after exact candidate qualification. The publication workflow automatically refreshes the managed download block only after verifying the published assets; do not promote a development release to stable or change the runtime update trust.



[Build 43 evidence](../appliance/BUILD-43.md) · [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53243130610) · [Verified publication](https://github.com/agit8or1/pr0tect/actions/runs/53249058639). IPsec interface creation failed on both firmware paths; the signed upgrade and native Windows acceptance gates remain open.

[Build 42 evidence](../appliance/BUILD-42.md) · [Independent readback](https://github.com/agit8or1/pr0tect/actions/runs/53203302389)

[Build 41 evidence](../appliance/BUILD-41.md) · [Independent re-download](https://github.com/agit8or1/pr0tect/actions/runs/53189034419) · [Publication verification](https://github.com/agit8or1/pr0tect/actions/runs/53196003475) · [Original ISO artifact](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18419279624) · [Original checksum artifact](https://github.com/agit8or1/pr0tect/actions/runs/53182436809/artifacts/18420280737). The original Actions artifacts require GitHub sign-in and expire April 1, 2027 UTC. Native Windows desktop acceptance remains open.

## Build 40 — previous qualified ISO, temporary authenticated download

**[Download pr0tect-os-40.iso](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411891732)** · [SHA256SUMS-40](https://github.com/agit8or1/pr0tect/actions/runs/53162988380/artifacts/18411448564) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53164997682)

Size: 1,039,859,712 bytes (991.7 MiB). SHA-256: `4d736bf839c5bb17592a3c12162095e1f4b1259f396868eab1832a48c75c87d9`. GitHub sign-in required; artifacts expire April 1, 2027 UTC. All eight exact-image qualification workflows passed. [Permanent publication](https://github.com/agit8or1/pr0tect/actions/runs/53174363745) failed at GitHub release creation (HTTP 403); no permission or signing bypass attempted. At the time of Build 40, Build 38 was the permanent public fallback. Unsigned development installer for **isolated disposable blank lab disks only**. No compatible signed .p0u; preserve existing installations. Not RC1 or production.

[Build evidence](../appliance/BUILD-40.md). Both BIOS and non-Secure-Boot UEFI passed installation, real TLS 1.2 and 1.3 HTTPS, rejection of legacy/CBC-only negotiation, desktop/mobile Chromium, dual-NIC DHCP/static rollback and cold boot, actual default-deny/NAT/blacklist traffic, VGA keyboard navigation, invalid update signature rejection, report authorization/persistence, and eight disk-safety cases. Windows 10/11 native-client testing remains an open RC1 gate. No appliance or main branch change.

## Build 38 — verified development ISO evidence

[Public prerelease](https://github.com/agit8or1/pr0tect/releases/tag/os-build-38) · [Successful publication and asset verification](https://github.com/agit8or1/pr0tect/actions/runs/53159335396) · [Original ISO artifact (temporary fallback)](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18383704509) · [Original checksum artifact](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384266630)

**[Download pr0tect-os-38.iso](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/pr0tect-os-38.iso)** (922,943,488 bytes; 880.2 MiB) · [SHA256SUMS-38](https://github.com/agit8or1/pr0tect/releases/download/os-build-38/SHA256SUMS-38) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53101485393)

SHA-256: `aef172fc453cf57f6dde7934d569380051bf0a902248e22968a8bbd944ff016d`. Permanent GitHub development prerelease assets; the original Actions artifacts expire April 1, 2027 UTC. Unsigned development installer, **fresh disposable blank lab disk only**. No compatible signed .p0u; do not overwrite existing installations. Not RC1 or the stable release.

[Build evidence](../appliance/BUILD-38.md). Both BIOS and non-Secure-Boot UEFI passed optical install, disk readback, authenticated HTTPS and installed desktop/mobile browser checks, default VGA keyboard flow and clean shutdown, dual-NIC DHCP/static rollback and cold boot, actual IPv4 NAT/default-deny/reputation packet receipts, invalid update signature rejection with unchanged slots, private intelligence report persistence and viewer denial, and all eight serial installer cancellation/nonblank disk safety cases. [Final VGA qualification](https://github.com/agit8or1/pr0tect/actions/runs/53107734689). The independently downloaded image matches the pinned [source 0d8c46d](https://github.com/agit8or1/pr0tect/commit/0d8c46d5a04f92911ec3c2af81713966461eacaa) and inherited trust. This is derived media, not a clean full-source rebuild. Appliance-managed feed synchronization, live GeoIP/IPS, full VPN interoperability, operator redesign and remaining RC1 gates are open. [Actual installed browser screenshots](https://github.com/agit8or1/pr0tect/actions/runs/53092963876/artifacts/18384510823).

**Archived Build 37:** [ISO](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18381182765) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53089121977/artifacts/18380669230) · [Evidence](../appliance/BUILD-37.md).

## Build 36 — archived development ISO

**[Download pr0tect-os-36.iso](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18365023247)** (689,242,112 bytes; 657.3 MiB) · [SHA256SUMS-36](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18364918623) · [Independent re-download verification](https://github.com/agit8or1/pr0tect/actions/runs/53056335266)

SHA-256: `2b0558d737f3c23b551e3480a7e47636ea5cec559ae684e7533f92574b8cfe08`. GitHub sign-in required; expires March 31, 2027. Unsigned development installer, **fresh disposable blank lab disk only**. No compatible signed .p0u; do not overwrite existing installations. Not RC1 or the main public release.

[Build evidence](../appliance/BUILD-36.md). [Historical Build 35 download](../appliance/BUILD-35.md). Older public and maintainer draft downloads are retained below.

## Build 28 (onboarding development checkpoint)

Build 28 source and verification are in [draft PR #22](https://github.com/agit8or1/pr0tect/pull/22). [Build 28 evidence](../appliance/ONBOARDING-28.md) and [SHA-256](SHA256SUMS-28). **[Native Build 28 draft ISO attachment](https://github.com/agit8or1/pr0tect/releases/tag/untagged-bdd97d30cb46fa109f80)** — 454,828,032 bytes. [GitHub downloaded it again and verified SHA-256](https://github.com/agit8or1/pr0tect/actions/runs/52874062196). Repository maintainer sign-in required. Older downloads do not contain the fixes. Keep the draft non-public pending installer/platform requalification.

## Build 27 (maintainer-accessible draft)

**[Actual Build 27 ISO attachment](https://github.com/agit8or1/pr0tect/releases/tag/untagged-a59848ca0dddb2e077c0)** — 450,215,936 bytes (429.36 MiB), with [SHA256SUMS-27](SHA256SUMS-27). The native release upload was re-downloaded and verified by [GitHub Actions](https://github.com/agit8or1/pr0tect/actions/runs/52864546130). This is a non-public draft, not RC1. Modern x86-64 CPU required for verified Suricata operation; QEMU default qemu64 fails IDS. Fresh installation on a new disposable blank disk only; select SeaBIOS or OVMF with Secure Boot disabled, modern CPU, two NICs, 3–4 GiB RAM and 8 GiB disk recommended. No earlier-key upgrade. [Actual validation evidence](../appliance/EXPANDED-27.md).

## Build 25 (archived public lab download)

**[Download the Build 25 installer ISO](https://agit8or1.github.io/pr0tect/)**

Click **Download installer ISO**, then **Save pr0tect-os-25.iso** after SHA-256 verification. The 85,037,056-byte image is delivered as a complete ISO, with no Python, Git checkout or build tools required. See [SHA-256 checksum](SHA256SUMS-25) and [lab public key](lab21.pub).

The public page reconstructs the ISO from [immutable Git media](https://github.com/agit8or1/pr0tect/tree/f3c4ece171ad2e28deabf594ffb14782f4613b1f/os/media), verifies its expected length and digest, and offers the complete file. Build 25 does not have a standalone GitHub Release attachment. The optional Build 26 update is not offered publicly.

Use an isolated disposable x86-64 VM with one blank internal disk and two distinct network adapters. Proxmox: choose SeaBIOS (legacy BIOS) or OVMF (UEFI with a separate EFI variables disk without pre-enrolled keys). Put CD/DVD first for installation, detach ISO after verification, then boot from the installed disk. The unsigned media does not support Secure Boot. The installer defaults to the local console and requires explicit Yes; default No does not modify the disk.

Fresh installation is necessary to gain BIOS boot support; a signed update does not replace the bootloader. Build 25 retains the same lab update trust as Build 21; Build 19/20 and earlier have separate trust chains.

After enrollment, option 9 configures WAN/LAN by stable ID, device name or MAC. Choose DHCP or static WAN, configure the LAN address and optional LAN DHCP, then confirm. Option 1 displays actual adapter identities and IPs; option 14 retries primary WAN DHCP if it was unavailable. Option 3 opens private HTTPS management.

[Installation and recovery](../appliance/README.md) · [Test evidence](../appliance/EVIDENCE.md) · [RC1 gates](../RC1.md)

## Archives

[Build 21 ISO (UEFI only)](https://agit8or1.github.io/pr0tect/build21.html) · [Build 19/20](https://agit8or1.github.io/pr0tect/build19.html)
