# Download pr0tect OS — Build 19 (lab development)

**[Download installer ISO / signed test update](https://github.com/agit8or1/pr0tect/raw/refs/heads/main/os/downloads/get19.html)**

Save the linked HTML page locally (right-click / long-press → **Save link as**), open it in Chrome or Edge, select **Installer ISO**, and save the file after the integrity check. No Python or build tools are needed. The ISO is 83,968,000 bytes (80.1 MiB). See [checksums](SHA256SUMS-19) and the [lab public key](lab19.pub).

Fresh install only: this build has a new lab signing key. The optional Build 20 update is a same-feature upgrade exercise from Build 19, not an upgrade for Build 17 or earlier. Back up existing systems and install on a separate lab disk. Never replace an installed trust key to force an upgrade.

## Command line (optional)

From a checkout of main:

| Purpose | Command |
| --- | --- |
| Fresh UEFI ISO | `python3 os/downloads/download19.py iso` |
| Same-key update from Build 19 | `python3 os/downloads/download19.py upgrade` |

The browser and Python paths retrieve the same [immutable Git media](https://github.com/agit8or1/pr0tect/tree/12191ef5617fd6dc0275157c81b413ae7d191c75/os/media), validate length and SHA-256, and produce a complete file. Media are retained in integration history, not the source tree, to keep the legacy Gateway archive within its limit. GitHub does not currently offer a release asset from this publishing connection; the download page is the supported public path.

## Requirements and restrictions

Use a disposable isolated x86-64 UEFI VM with a blank disk, WAN and LAN NICs, and local console. The installer erases its selected disk, the ISO is unsigned and the runtime boot volume is not encrypted. A production release requires independent review and authorized signing. Read [installation and recovery](../appliance/README.md), [test evidence](../appliance/EVIDENCE.md) and the [RC1 checklist](../RC1.md).

## Historical Build 17

The [Build 17 downloader](get17.html), [checksums](SHA256SUMS), [lab public key](lab17.pub), [offline migration report](pr0tect-17-Migration-Review.html) and [management tools](pr0tect-17-management-tools.zip) remain available for earlier labs. They are not the Build 19 installation image. Do not mix trust chains.
