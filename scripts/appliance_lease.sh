#!/bin/sh
# Private appliance console only. Each dedicated table must have a single writer.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
[ "$#" -eq 2 ] || die 'Usage: sh appliance_lease.sh opnsense|pfsense SERVICE'
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ -t 0 ] && [ -t 1 ] || die 'Use a local privileged appliance console.'
case "$1" in
    opnsense) [ -x /usr/local/sbin/opnsense-version ] || die 'Expected OPNsense.' ;;
    pfsense) [ -f /etc/inc/config.inc ] && [ -f /etc/version ] && [ ! -x /usr/local/sbin/opnsense-version ] || die 'Expected pfSense.' ;;
    *) die 'Select opnsense or pfsense.' ;;
esac
case "$2" in ''|*[!a-z0-9_]*) die 'Use a lower-case service alias suffix with letters, digits and underscores.' ;; esac
[ "${#2}" -le 20 ] || die 'Use a suffix up to 20 characters.'
table="pr0tect_$2"
printf 'Client IPv4 from the approved gateway restriction: '
IFS= read -r client
printf '%s\n' "$client" | awk -F. '
    NF!=4 { exit 1 }
    { for (i=1;i<=4;i++) if ($i !~ /^[0-9]+$/ || length($i)>3 || $i>255 || ($i ~ /^0/ && length($i)>1)) exit 1 }
    $1==0 || $1==127 || $1>=224 { exit 1 }' || die 'Expected one unicast IPv4 address.'
printf 'UTC expiry as Unix seconds from gateway: '
IFS= read -r expiry
case "$expiry" in *[!0-9]*|'') die 'Expected Unix seconds.' ;; esac
[ "${#expiry}" -eq 10 ] || die 'Invalid time.'
now=$(date +%s)
[ "$expiry" -gt "$now" ] && [ "$expiry" -le "$((now+3600))" ] || die 'Expiry must be within one hour.'
pf_table() { /sbin/pfctl -t "$table" -T "$@"; }
contains() {
    entries=$(pf_table show) || return 2
    printf '%s\n' "$entries" | awk -v ip="$client" '$1==ip || $1==ip"/32" { found=1 } END { exit !found }'
}
pf_table show >/dev/null || die 'Create the dedicated table and service-specific rule first.'
if contains; then die 'Address already present. No ownership taken.'; else [ "$?" -eq 1 ] || die 'Cannot read table.'; fi
printf '%s table %s · add %s until %s UTC. Type APPROVE or press Enter to reject: ' "$1" "$table" "$client" "$(date -u -r "$expiry" '+%F %T')"
IFS= read -r decision
[ "$decision" = APPROVE ] || { echo 'Rejected. Table unchanged.'; exit 0; }
now=$(date +%s)
remaining=$((expiry-now))
[ "$remaining" -gt 0 ] && [ "$remaining" -le 3600 ] || die 'Preview expired.'
lock="/var/run/pr0tect-${table}.lease"
mkdir "$lock" || die 'Check the existing lease and table before continuing.'
owned=0
finish() {
    trap - EXIT INT TERM HUP
    if [ "$owned" = 1 ]; then
        pf_table delete "$client" >/dev/null || die 'Deletion failed. Inspect the dedicated table immediately.'
        if contains; then die 'Address still present. Inspect the dedicated table.'; else [ "$?" -eq 1 ] || die 'Cannot confirm removal.'; fi
        echo 'Removal confirmed.'
    fi
    rmdir "$lock"
}
trap finish EXIT
trap 'exit 1' HUP TERM INT
if contains; then die 'Address now present. No change.'; else [ "$?" -eq 1 ] || die 'Cannot read table.'; fi
owned=1
pf_table add "$client" >/dev/null || die 'Approval failed.'
contains || die 'Cannot verify addition.'
echo 'Active. Keep this console open. Press Ctrl+C to roll back now.'
while [ "$remaining" -gt 0 ] && [ "$(date +%s)" -lt "$expiry" ]; do
    sleep 1
    remaining=$((remaining-1))
done
echo 'Expired.'
