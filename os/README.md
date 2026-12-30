# pr0tect OS

[Download ISO and UI upgrade](downloads/README.md) · [Operator guide](appliance/README.md) · [Validation](appliance/EVIDENCE.md) · [Roadmap](ROADMAP.md) · [RC1 checklist](RC1.md)

This is the standalone x86-64 firewall and router. Build 19 includes the [current dashboard](../README.md#os-screenshots), named operators, alerts and dedicated interface management. It is a lab development build, not RC1.

1. On an isolated lab network, prepare a disposable UEFI VM with a blank disk and separate WAN and LAN adapters. Check the [hardware and deployment notes](appliance/README.md#hardware-and-deployment) first. Installation erases the target disk.
2. Boot **pr0tect-os-19.iso** for a fresh install. For testing signed upgrades of a fresh Build 19 install, use **pr0tect-20.p0u**. Prior releases have a different trust key; do not change trust to force the update. Keep local console access for recovery.
3. For migration, review a copy of the XML offline, then use the dashboard Migration tab. Verify interface roles, unsupported items and rule order before confirming any trial.

The tested target is QEMU with OVMF. The installer uses unsigned UEFI media. The update key is for lab use and local state is unencrypted. Keep this build off public uplinks and production networks.

## Source layout

- [appliance/](appliance/README.md) contains the OS installer, console, dashboard, services and tests. [Rebuild instructions](appliance/README.md#rebuild) use **os/appliance/build.sh** and write to ignored **os/dist/**.
- [downloads/](downloads/README.md) contains the media retrieval tool, checksums, public key and offline migration utility.
- [Offline applicability checks](preview.py) remain standalone tests. The retired RAM-only boot demo is available in [repository history](https://github.com/agit8or1/pr0tect/tree/8bd8cd1986cb9657e8b0a6383ac608298d9696ca/os).
