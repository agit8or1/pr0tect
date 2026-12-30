# pr0tect OS 17

[Download ISO and UI upgrade](downloads/README.md) · [Operator guide](appliance/README.md) · [Validation](appliance/EVIDENCE.md) · [Roadmap](ROADMAP.md)

This is the standalone x86-64 firewall and router. The [Gateway application](../README.md#pr0tect-gateway) has its own installer and release channel.

1. On an isolated lab network, prepare a disposable UEFI VM with a blank disk and separate WAN and LAN adapters. Check the [hardware and deployment notes](appliance/README.md#hardware-and-deployment) first. Installation erases the target disk.
2. Boot **pr0tect-os-17.iso** for a fresh install. For a compatible lab appliance with the same signing key, use **pr0tect-17.p0u** through the management UI. Keep local console access for recovery.
3. For migration, review a copy of the XML offline, then use the dashboard Migration tab. Verify interface roles, unsupported items and rule order before confirming any trial.

The tested target is QEMU with OVMF. The installer uses unsigned UEFI media. The update key is for lab use and local state is unencrypted. Keep this build off public uplinks and production networks.

## Source layout

- [appliance/](appliance/README.md) contains the OS installer, console, dashboard, services and tests. [Rebuild instructions](appliance/README.md#rebuild) use **os/appliance/build.sh** and write to ignored **os/dist/**.
- [downloads/](downloads/README.md) contains the media retrieval tool, checksums, public key and offline migration utility.
- [Original RAM-only preview](LEGACY-PREVIEW.md) documents the historical M01 experiment. The top-level os/build.sh builds that experiment only.
