# Build 45 — rejected

[BIOS and UEFI diagnostics](https://github.com/agit8or1/pr0tect/actions/runs/53305189750) both show xfrm6_tunnel returning address family not supported, followed by an unresolved xfrm_interface dependency. The installed boot configuration globally disabled the IPv6 family. No Build 45 release. Build 46 tests interface-level disablement and a live XFRM probe while retaining module lockdown. This requires new installed bootloaders. An update to the kernel and initrd alone does not change embedded GRUB settings. Keep Build 43 primary until qualification.
