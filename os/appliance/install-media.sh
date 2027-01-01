#!/bin/busybox sh
# Search optical and USB installation media only; never mount internal targets.
# This is sourced by installer-init. The digest embedded in the initramfs
# identifies the payload independently of the media filesystem.
find_install_media() {
    local node name
    mkdir -p /media
    for node in /sys/block/sr* /sys/block/sd*; do
        [ -e "$node" ] || continue
        name=${node##*/}
        case "$name" in
            sr*) ;;
            sd*) case "$(readlink -f "$node")" in */usb*/*) ;; *) continue;; esac ;;
            *) continue;;
        esac
        # Optical images and USB images can expose the ISO directly as a disk.
        if mount -t iso9660 -o ro,nodev,nosuid,noexec "/dev/$name" /media 2>/dev/null; then
            if [ -f /media/boot/disk.gz ] && [ ! -L /media/boot/disk.gz ]; then
                payload=/media/boot/disk.gz
                echo "  Installation media: /dev/$name (read-only)"
                return 0
            fi
            umount /media || return 1
        fi
    done
    return 1
}
