# Expanded Build 27 — lab evidence

Development checkpoint only, not RC1 or a production release. Build 27 uses a distinct Ed25519 lab update key; clean installation is required to gain the new partition layout. Never distribute the private key.

## Exact image

- ISO: 450,215,936 bytes (429.36 MiB), SHA-256 69802cc0cbcdcfec8619a6a12197423fb27bd3fc797779b599a0f257d70592c8.
- Signed bundle: SHA-256 738465f0c125aa94cfc0bb2ffa8b13680289201af8333f8c8af125eb94cb60e5. Detached Ed25519 header verification and payload length/digest passed. Bundle is not a supported upgrade from Build 25.
- Both BIOS and UEFI El Torito boot entries reported by xorriso. MBR installed image contains 768 MiB FAT boot/slot partition and a 512 MiB ext4 data partition. The image writes 1,281 MiB and uses no network during installation.
- Actual staged root inventory: 615 dependency-closed kernel modules; 605 firmware file paths. These are inventory counts, not claims of tested support for 615 drivers or physical devices.
- The existing locally patched BusyBox and DHCP relay were extracted byte-for-byte from verified Build 25 and their corresponding source/build instructions are embedded in ISO. The additional Debian package archive index was checked against the Debian trixie InRelease signatures and SHA-256; every additional downloaded package was checked against the index and recorded in expanded-packages.lock.json. This is not fresh comprehensive vulnerability or license qualification.
- NVD annual 2026 source: https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz ; published SHA-256 over decompressed bytes, expanded size and complete count verified. CISA KEV source: https://github.com/cisagov/kev-data (official mirror), exact fetched SHA-256 and catalog count recorded. The KEV snapshot is HTTPS-sourced and not independently signed. Neither data input is executable policy. The data volume is seeded with the database, not copied into the RAM root.

## Qualification so far

- 58 local unit tests passed, including partition-table validation, read-only scanner boundaries, default console and consent, bounded incident persistence, read-only CVE lookup permissions, rule-group validation, and DNS block input validation.
- Actual SeaBIOS optical installation entered explicit consent, wrote the verified image and completed full on-disk SHA-256 readback.
- Initial 3 GiB installed-VM run exited unexpectedly while large media uploads were also active. This is not treated as a passing boot. A retry on the extracted byte-verified installation image at 2 GiB booted via SeaBIOS to first administrator enrollment; the FAT kernel and initrd matched the signed package. Resource pressure is a hypothesis, not a proven root cause.
- Installed-network, UEFI and live service qualification in progress. Do not claim independent certification, complete inline IPS, authenticated IPsec tunnel support, complete historical CVE coverage, full persistent EVE/traffic retention, bare-metal qualification or Secure Boot.

## Remaining mandatory work

Full offline historical CVE coverage and independently signed refresh, storage sizing/expansion and retention; full inline IDS/IPS verdict testing, active IPsec and multi-peer VPN/IPv6; production key/signing chain, reproducibility, actual hardware, stress, power-loss, A/B recovery and independent security review. Keep initial policy default-deny and management private. No customer deployment.
