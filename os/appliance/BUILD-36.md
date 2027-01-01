# Build 36 — unsigned development media (not RC1)

Source/build checkpoint: [d2573cd5c72a9a4b2ff3d22d17b4ce188b1dcf2c](https://github.com/agit8or1/pr0tect/commit/d2573cd5c72a9a4b2ff3d22d17b4ce188b1dcf2c), [build and test run 53050137440](https://github.com/agit8or1/pr0tect/actions/runs/53050137440).

- [Raw ISO artifact](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18365023247): 689,242,112 bytes.
- [SHA256SUMS-36](https://github.com/agit8or1/pr0tect/actions/runs/53050137440/artifacts/18364918623): `2b0558d737f3c23b551e3480a7e47636ea5cec559ae684e7533f92574b8cfe08`.
- GitHub sign-in required; Actions retention expires March 31, 2027. No permanent public release attachment.
- [Independent GitHub readback](https://github.com/agit8or1/pr0tect/actions/runs/53056335266): passed on December 31, 2026. The separate run re-downloaded both ISO files and the checksum, checked exact lengths and SHA-256, compared all six source files against the pinned build checkout, confirmed version 36 and byte-for-byte inherited trust. DER public-key SHA-256: `cb51236208b3d13b76f8764426157749ef0648bc0705861c0e4b9b9e898ee593`.

## Actual completed checks

The build job passed all steps on December 31, 2026. Its logs show 18 source regression tests (tunnel, edge and isolated signing fixture continuity) and two update browser/confirmation tests. The latter use intercepted GitHub downloads and a fixture upload receiver, not a real signed upgrade. The base Build 35 hash was verified; all six replaced appliance files and the version were compared to the checkout, and untouched initramfs entries including trust.pem were verified unchanged. The final ISO readback and SHA-256 matched the uploaded raw artifact metadata.

Both BIOS and non-Secure-Boot UEFI QEMU optical installations passed actual disk readback, installed disk boot, owner enrollment and login, single-NIC private management setup, authenticated HTTPS, incorrect-password and origin/CSRF rejection, cookie checks, dashboard API and read-only QEMU agent discovery with guest-exec denied. The checksum was rechecked after both VM tests.

Additional exact-image installed Chromium acceptance: [run 53070123921](https://github.com/agit8or1/pr0tect/actions/runs/53070123921) passed both BIOS and UEFI on December 31, 2026 Eastern (January 1 UTC). Each job independently downloaded and hash-checked the original ISO, performed a fresh serial optical installation, then exercised the real private HTTPS login, desktop overview, NIC inventory, keyboard settings search, widget visibility, themes, setup, and 390px-wide VPN and signed-update navigation. No live peer traffic or signed update was exercised.

Additional exact-image installer safety: [run 53076798974](https://github.com/agit8or1/pr0tect/actions/runs/53076798974) passed eight cases on December 31, 2026 Eastern (January 1 UTC). Each firmware mode (BIOS and non-Secure-Boot UEFI) independently downloaded and hash-checked the original ISO, then verified default cancellation, explicit No, and refusal of disks with fixture data near the head or tail. Every disposable 2 GiB target retained its complete original SHA-256 and size; nonblank targets never offered write consent. These tests used the serial installer and do not establish default VGA or arbitrary nonblank-disk detection coverage.

Additional exact-image unsigned-update rejection: [run 53087510365](https://github.com/agit8or1/pr0tect/actions/runs/53087510365) passed both BIOS and non-Secure-Boot UEFI on December 31, 2026 Eastern (January 1 UTC). Each job installed the independently hash-checked ISO, authenticated to private HTTPS, and submitted an isolated fixture with a structurally valid header and payload digest but an invalid signature. The supervisor's signature verifier was observed, HTTPS rejected the request, and a clean shutdown allowed boot record, active kernel/initrd hashes and inactive slot directory to be compared unchanged. The earlier run 53083185103 timed out waiting for a final power-off confirmation; the harness now completes that confirmation. This is a rejection test, not a compatible signed update, rollback, or release certification.

## Changes and limits

Includes OpenVPN and IPsec status handling and configured-peer WireGuard counters/handshake telemetry; unavailable data remains unknown. This is derived from the hash-checked Build 35 image, not a clean source rebuild. It uses the inherited inaccessible signing authority; signing enrollment is deferred until RC qualification. There is no compatible signed .p0u for this image, no unsigned update package and no change to the appliance update verifier or update channels.

Use only a fresh disposable blank disk in an isolated lab VM. Do not replace an existing installation or use production secrets or traffic. Full default VGA, physical hardware, broader NIC/DHCP/routing, actual VPN/blacklist/firewall traffic, signed upgrade and rollback/restore, MFA, load, Secure Boot and all eleven RC1 phases require additional exact-build evidence. Earlier builds' tests do not automatically qualify Build 36. No main promotion or RC claim.
