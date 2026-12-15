#!/bin/sh
# Private appliance console only. Each dedicated table must have a single writer.
set -eu
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
action=${3:-lease}
[ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ "$action" = recover ]; } || die 'Usage: sh appliance_lease.sh opnsense|pfsense SERVICE [recover]'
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
lock="/var/run/pr0tect-${table}.lease"
if [ "$action" = recover ]; then
    [ -d "$lock" ] && [ ! -L "$lock" ] && [ -f "$lock/owner" ] && [ ! -L "$lock/owner" ] || die 'No recorded owner. Inspect the table manually.'
    IFS=' ' read -r pid family recorded expiry extra < "$lock/owner" || die 'Incomplete ownership record.'
    case "$pid" in *[!0-9]*|0*|'') die 'Invalid owner.' ;; esac
    [ "${#pid}" -le 9 ] && [ "$family" = "$1" ] && [ "$recorded" = "$client" ] && [ -z "$extra" ] || die 'Ownership mismatch. Table unchanged.'
    if kill -0 "$pid" 2>/dev/null; then die 'Owner still present. Use the original console.'; fi
else
    printf 'UTC expiry as Unix seconds from gateway: '
    IFS= read -r expiry
fi
case "$expiry" in *[!0-9]*|'') die 'Expected Unix seconds.' ;; esac
[ "${#expiry}" -eq 10 ] || die 'Invalid time.'
now=$(date +%s)
[ "$action" = recover ] || { [ "$expiry" -gt "$now" ] && [ "$expiry" -le "$((now+3600))" ]; } || die 'Expiry must be within one hour.'
pf_table() { /sbin/pfctl -t "$table" -T "$@"; }
contains() {
    entries=$(pf_table show) || return 2
    printf '%s\n' "$entries" | awk -v ip="$client" '$1==ip || $1==ip"/32" { found=1 } END { exit !found }'
}
pf_table show >/dev/null || die 'Create the dedicated table and service-specific rule first.'
remove_entry() {
    pf_table delete "$client" >/dev/null || die 'Deletion failed. Inspect the dedicated table immediately.'
    if contains; then die 'Address still present. Inspect the dedicated table.'; else [ "$?" -eq 1 ] || die 'Cannot confirm removal.'; fi
    echo 'Removal confirmed.'
}
if [ "$action" = recover ]; then
    printf 'Interrupted lease on %s for %s until %s UTC. Verify exclusive ownership. Type REMOVE or press Enter to cancel: ' "$table" "$client" "$(date -u -r "$expiry" '+%F %T')"
    IFS= read -r decision
    [ "$decision" = REMOVE ] || { echo 'Cancelled. Table unchanged.'; exit 0; }
    mkdir "$lock/recovering" || die 'Recovery already in progress. Inspect the table.'
    trap 'rmdir "$lock/recovering"' EXIT
    [ "$(cat "$lock/owner")" = "$pid $family $client $expiry" ] || die 'Owner changed. Table unchanged.'
    if contains; then remove_entry; else [ "$?" -eq 1 ] || die 'Cannot read table.'; fi
    rm "$lock/owner"
    rmdir "$lock/recovering"
    trap - EXIT
    rmdir "$lock"
    echo 'Recovery complete. Address absent.'
    exit 0
fi
if contains; then die 'Address already present. No ownership taken.'; else [ "$?" -eq 1 ] || die 'Cannot read table.'; fi
printf '%s table %s · add %s until %s UTC. Type APPROVE or press Enter to reject: ' "$1" "$table" "$client" "$(date -u -r "$expiry" '+%F %T')"
IFS= read -r decision
[ "$decision" = APPROVE ] || { echo 'Rejected. Table unchanged.'; exit 0; }
now=$(date +%s)
remaining=$((expiry-now))
[ "$remaining" -gt 0 ] && [ "$remaining" -le 3600 ] || die 'Preview expired.'
mkdir "$lock" || die 'Check the existing lease and table before continuing.'
owned=0
finish() {
    trap - EXIT INT TERM HUP
    if [ "$owned" = pending ]; then
        echo 'Addition uncertain. Check the table and ownership record before recovery.' >&2
        return 1
    fi
    if [ "$owned" = 1 ]; then remove_entry; fi
    rm -f "$lock/owner"
    rmdir "$lock"
}
trap finish EXIT
trap 'exit 1' HUP TERM INT
if contains; then die 'Address now present. No change.'; else [ "$?" -eq 1 ] || die 'Cannot read table.'; fi
printf '%s %s %s %s\n' "$$" "$1" "$client" "$expiry" > "$lock/owner"
owned=pending
pf_table add "$client" >/dev/null || die 'Approval failed.'
contains || die 'Cannot verify addition.'
owned=1
echo 'Active. Keep this console open. Press Ctrl+C to roll back now.'
while [ "$remaining" -gt 0 ] && [ "$(date +%s)" -lt "$expiry" ]; do
    sleep 1
    if ! contains; then die 'Membership lost or table unavailable. Verify the appliance rule.'; fi
    remaining=$((remaining-1))
done
echo 'Expired.'
