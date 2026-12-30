# Build 17 lab media

These files belong to **pr0tect OS**, not the managed gateway application. Use only in an isolated test environment. The ISO is unsigned; the update package uses a lab development signing key. These checksums establish file identity and integrity, not production approval or independent publisher authentication.

## Retrieve all four files

From a checkout of this repository, run:

```sh
python3 os/media/assemble.py --output ./pr0tect-17-media
cd pr0tect-17-media
sha256sum -c ../os/media/SHA256SUMS
```

The assembler joins the 21 ISO chunks and 13 update chunks in order, verifies all four SHA-256 digests, and refuses to replace existing output files. The resulting files are:

| File | Purpose |
| --- | --- |
| `pr0tect-os-17.iso` | Fresh installation in an isolated lab |
| `pr0tect-17.p0u` | Update an existing compatible lab installation |
| [pr0tect-17-Migration-Review.html](pr0tect-17-Migration-Review.html) | Offline inspection of pfSense or OPNsense XML |
| [pr0tect-17-management-tools.zip](pr0tect-17-management-tools.zip) | Operator and acceptance tools, including the lab public key |

The chunks were checked individually against the original saved ISO and update file. The complete media were independently assembled and matched the original [SHA256SUMS](SHA256SUMS). These checks do not exercise installation, boot or physical network behavior. Follow the [Build 17 field pilot guide](../appliance/README.md) before testing. Do not replace a production firewall with this build.
