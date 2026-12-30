# Build 17 downloads

Use only on an isolated test network. Read the [installation and upgrade guide](../appliance/README.md) before booting.

## Browser download

Save [get17.html](https://github.com/agit8or1/pr0tect/raw/refs/heads/main/os/downloads/get17.html) locally using **Save link as**, open it in a modern browser and select **Installer ISO** or **UI upgrade**. Keep the page open until the verified save link appears. The page uses the pinned GitHub parts below and checks length and SHA-256. Compare the saved file with [SHA256SUMS](SHA256SUMS). Allow about 300 MB of free memory. If GitHub downloads are blocked, check your network before retrying.

## Optional command line

From the root of a checkout of **main**, run the command for the file you need. Python 3 retrieves pinned GitHub media parts, checks the exact length and SHA-256, and writes the finished file in your current directory. Use a local filesystem supporting hard links. Existing files are preserved.

| Purpose | Command | Verified output |
| --- | --- | --- |
| Fresh UEFI install | `python3 os/downloads/download.py iso` | `pr0tect-os-17.iso` |
| Existing compatible lab appliance | `python3 os/downloads/download.py upgrade` | `pr0tect-17.p0u` |

The [media parts](https://github.com/agit8or1/pr0tect/tree/694835c9028694a8ecb3b03b6a3d5473613a7d45/os/media) are stored separately to keep the Gateway source archive below the updater's 32 MiB limit. Individual parts cannot boot or upgrade an appliance. The exact media commit is retained in the integration history so downloads do not depend on a live feature branch. The files are excluded from the current source tree to preserve the Gateway archive size limit.

- [SHA256SUMS](SHA256SUMS) and [lab public key](lab17.pub)
- [Offline pfSense and OPNsense review](pr0tect-17-Migration-Review.html) — save the raw HTML locally and open it on a trusted workstation. Keep configuration backups out of Git.
- [Management tools](pr0tect-17-management-tools.zip)
- [Test results and limitations](../appliance/EVIDENCE.md)

The ISO is unsigned. The upgrade uses a development key. Never use the OS package in the separate Gateway application.
