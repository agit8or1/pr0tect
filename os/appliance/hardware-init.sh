#!/bin/busybox sh
# Load only hardware observed by the running kernel, before disabling modules.
# Never accept module arguments from the management interface.
loader=/usr/bin/modprobe
[ -x "$loader" ] || exit 0
probe() { "$loader" -- "$1" >/dev/null 2>&1; }
for dev in /sys/bus/pci/devices/*; do
    [ -r "$dev/class" ] && [ -r "$dev/modalias" ] || continue
    case "$(cat "$dev/class")" in
        0x01*|0x02*|0x0c03*) probe "$(cat "$dev/modalias")" || true ;;
    esac
done
# Some attached network and storage devices are not PCI functions themselves.
for m in virtio_console virtio_mmio ext4 nfnetlink_queue nft_queue tun xfrm_user xfrm_interface ghash_generic gcm seqiv aesni_intel esp4 ah4; do
    probe "$m" || true
done
# USB probes are resolved only against the staged wired-NIC, HID and storage
# module set, not an unrestricted firmware or module download.
for dev in /sys/bus/usb/devices/*; do
    [ -r "$dev/modalias" ] || continue
    probe "$(cat "$dev/modalias")" || true
done
