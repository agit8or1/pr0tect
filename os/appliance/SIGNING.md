# Development media and RC signing policy

Do not install legacy builds 33–41 to fix update compatibility. They trust an unavailable temporary authority. The independently re-downloaded Build 37 ISO contains the same DER public-key SHA-256 as Build 36: `cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593`. A matching public fingerprint identifies the trust cohort, not possession of its private signing key. Build 38 source diagnostics display this installed public-key fingerprint in Updates; that source change is not packaged in Build 37. The GitHub 404 is an absent signed channel, not a reason to disable verification. No compatible update can be issued without the original signer. Leave the existing installation running until a newly enrolled cohort has passed a real upgrade and rollback test.

## Unsigned pre-RC development ISO distribution (owner-authorized)

Signing enrollment is deferred until RC qualification. Publish numbered unsigned fresh-install development ISOs with SHA256SUMS, exact source, isolated install/boot and regression evidence, and independent GitHub binary readback. Use disposable blank lab disks only; never overwrite an existing installation. The unsigned-media workflow must preserve the inherited update public key and existing signature verification. Do not generate or publish unsigned .p0u files, replace trust, or publish a signed-channel manifest without an approved signing authority. These ISO artifacts are not RC or production releases. Checksums detect corruption; they are not signatures.

The paired signing workflow below remains gated and separate. No enrollment or private-key request is needed for unsigned development ISO packaging.

## One-time enrollment on the trusted owner workstation (RC qualification)

Use Git Bash with OpenSSL 3 and authenticated GitHub CLI as agit8or1. Review enroll_signer.sh before running it. Run it from a local copy of the development branch with a separate encrypted backup drive available.

    gh auth status
    bash os/appliance/enroll_signer.sh

The script generates a password-encrypted Ed25519 backup under ~/pr0tect-signing and requires a second matching copy. Use a password manager to retain the password separately. The script verifies decryption, configures a GitHub environment restricted to the development branch with the owner as reviewer, sends the signing key through GitHub CLI secret storage, and commits the public fingerprint only. Never send a private key or backup password through a chat, issue, PR, or a build log. Retain the encrypted backups outside the build runner. Test restoring a copy to a separate trusted workstation. If a run stops halfway, retain the backups and check existing settings before retrying. The script refuses to overwrite an existing secret.

Review the exact code submitted for each signing job before approving the environment. Signing is privileged even when the source repository is public. Never approve untrusted workflows or use this development authority for production. Signing jobs require a matching repository pin, environment pin, and committed fingerprint. Recovery requires restoring the same key, verifying the public fingerprint, and restoring the environment secret from the trusted workstation. Do not change the pin to get past a failure.

## Publishing

Increment media_version in build.sh for each new development image. The Build 42 paired workflow uses the permanent Build 41 ISO, verifies its digest before the signing step and replaces the dashboard, version and trust anchor for new installations only. A newly enrolled key cannot authorize an upgrade on legacy installations. Review the payload inventory before bumping the version again. Missing inputs or missing signing credentials must block paired/signed publication; the separately verified unsigned installer workflow does not require signing credentials. Every generated package targets older builds of the same authority. A same-version reinstall through Updates is rejected.

After the image and signed payload pass verification and UEFI checks, the workflow uploads separate ISO, .p0u and SHA256SUMS artifacts with 90-day retention. The development channel publishes digest-addressed parts and manifest together on pr0tect-lab-channel. In private administration, select Updates, Development, then Check GitHub for updates. The browser downloads from GitHub, the appliance verifies the package, and the owner confirms the trial in private HTTPS. Local file upload is also supported. Stable stays on main and requires separate release qualification.

## Evidence and remaining gates

The local isolated test used a non-release key, a disposable VM and fixture version labels 36 and 37. HTTPS accepted a signed update, booted the newer slot, accepted web confirmation and rejected repeat confirmation. Browser tests intercepted both channels. The enrollment rehearsal used a mock GitHub CLI. None of these tests qualify an owner-signed ISO. Before recommending a reinstall, verify two consecutive builds with the restored owner authority, actual GitHub downloads and installation from the prior version, loss-of-access rollback, MFA and configuration retention. RC1 remains on hold.
