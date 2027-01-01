# Build 42 development ISO

[Release](https://github.com/agit8or1/pr0tect/releases/tag/os-build-42) · [Publication verification](https://github.com/agit8or1/pr0tect/actions/runs/53204195657) · [Installed UI evidence](https://github.com/agit8or1/pr0tect/actions/runs/53201120700/artifacts/18427615089)

The unsigned lab installer derives from Build 41, replacing only dashboard.html and the build number in the installed payload. Source revision `8961abda297da7553a7af9ca1e37f134bd4fc449`. SHA-256 `f7b1dd01b98340193a0a1066c7725b3230ff3c94f06ef49a9bb58929b096c4db` (1113653248 bytes).

## Update readiness

Updates now identifies the legacy lab authority and compares a public fingerprint locally. A match does not establish private key availability or validate an update. The original signer remains unavailable. Keep existing installations intact. This ISO cannot migrate trust. Do not install it to fix signing. A new authority only applies to appliances provisioned with its public key. No compatible signed .p0u is available.

## Verification

- [Build 42 unsigned development ISO](https://github.com/agit8or1/pr0tect/actions/runs/53201120700)
- [Independent Build 42 GitHub readback](https://github.com/agit8or1/pr0tect/actions/runs/53203302389)
- [Build 42 dual-NIC network lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53203302416)
- [Build 42 real firewall and blacklist traffic](https://github.com/agit8or1/pr0tect/actions/runs/53203302433)
- [Build 42 default local VGA console](https://github.com/agit8or1/pr0tect/actions/runs/53203302491)
- [Build 42 invalid update signature rejection](https://github.com/agit8or1/pr0tect/actions/runs/53203302365)
- [Build 42 installed source report lifecycle](https://github.com/agit8or1/pr0tect/actions/runs/53203302469)
- [Build 42 installer disk safety acceptance](https://github.com/agit8or1/pr0tect/actions/runs/53203302385)

Both BIOS and non-Secure-Boot UEFI passed installed browser checks including the mobile fingerprint comparison, authentication, and routed HTTPS with reduced MTU. Invalid signatures were rejected. Native Windows desktop testing, a positive authenticated upgrade, retained configuration and MFA, and rollback remain open. RC1 is on hold.
