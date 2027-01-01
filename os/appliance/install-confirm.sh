#!/bin/sh
# No disk modification happens here. A blank answer, EOF, or anything except
# an explicit yes declines. Keep this separate so consent can be tested.
confirm_install() {
    printf '\nInstall pr0tect OS on %s (%s GiB)?\n' "$1" "$2"
    printf '  This writes a new boot layout and destroys data in the target area.\n'
    printf '  Enter = cancel. Only an explicit yes authorizes the write.\n'
    printf 'Proceed with installation? [y/N]: '
    IFS= read -r answer || return 1
    case "$answer" in y|Y|yes|Yes|YES) return 0;; *) return 1;; esac
}
