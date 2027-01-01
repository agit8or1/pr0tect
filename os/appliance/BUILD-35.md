# Build 35 • development media

[GitHub ISO](https://github.com/agit8or1/pr0tect/actions/runs/53025547675/artifacts/18354609304) · [Checksum](https://github.com/agit8or1/pr0tect/actions/runs/53025547675/artifacts/18354887390) · [Build job](https://github.com/agit8or1/pr0tect/actions/runs/53025547675)

GitHub sign-in required. The artifact expires March 31, 2027. The 572,391,424-byte installer has SHA-256 `75cab431da50e2c1fa3636f3eb71ceb57e26b7a263da315a271d05f307b0a0cc`. Source checkpoint `12c35624a16f6d02d7089f054c7754f36d83c0eb`. This is derived from hash-checked older lab media. It is not a clean source rebuild or an RC. Use a separate blank test disk. Preserve existing installations.

## Operator changes

- Overview graphs management interface traffic when routing is off. A shortcut flags password-only administrators. Settings search recognizes threat intelligence and management terms.
- VPN exposes the three existing guided setup flows, engine details, per-peer WireGuard activity, client installation link and split tunnel settings template. Keep the client private key on the client. The text file alone is not an importable profile. OpenVPN and IPsec are fixed-peer configurations. Live peer-state integration for those two engines is outstanding.
- Updates supports on-demand browser retrieval from the repository and local signed uploads. The stable GitHub manifest and matching signed release are not published. Private web confirmation replaces the OS trial console decision. MFA enrollment can still require local authentication. A pre-existing private management path is required.

## Evidence and limits

[Separate download verification](https://github.com/agit8or1/pr0tect/actions/runs/53026288879) passed. The runner downloaded the actual ISO from GitHub, verified its hash and version, compared all four changed appliance files to source and verified the inherited public signing key fingerprint.

The GitHub job exercised UEFI optical installation, verified disk readback, boot, administrator enrollment, management configuration, authenticated HTTPS, origin and session checks and the guest agent. The preceding locally derived Build 34 also passed BIOS installation and browser checks after repeating an interrupted VM run with adequate disk space. Its disposable same-content A/B test exercised logout rollback, wrong-slot rejection, acceptance through the private web session and replay rejection. This is not a signed upgrade test.

Seven local Chromium dashboard suites passed including VPN navigation, peer template and invalid endpoint checks. GitHub update tests used a stub manifest, intercepted downloads and a test upload receiver. No production traffic, user gateway, personal key or live VPN peer was used.

The installed lab trust authority has no accessible private signer. An older trust key or a newly generated key cannot sign an update for this cohort. Do not disable signature checks or substitute a trust key. No installable .p0u was produced. A future release must establish durable signing custody and verify upgrade and rollback from the actual previous installation.

[Eleven required phases](../RC1-SCOPE.md) remain open. See [the release gate](../RC1.md) for other qualification requirements.
