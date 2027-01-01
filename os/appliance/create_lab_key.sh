#!/usr/bin/env bash
# Generate and verify offline backups only. No GitHub access or enrollment.
set -euo pipefail
set +x
umask 077
[[ $# == 1 && -d $1 ]] || { echo 'Usage: bash create_lab_key.sh /e (mounted encrypted backup drive)'; exit 2; }
dir="${HOME:?}/pr0tect-signing"
mkdir -p "$dir"
[[ ! -L $dir && ! "$dir" -ef "$1" ]] || exit 1
key="$dir/lab-ed25519.encrypted.pem"
backup="$1/lab-ed25519.encrypted.pem"
for file in "$key" "$backup"; do
  if [[ -e $file || -L $file ]]; then echo "Already exists, refusing to overwrite $file"; exit 1; fi
done
openssl version | grep '^OpenSSL 3\.'
echo 'Use a unique passphrase saved separately from both copies.'
tmp=$(mktemp "$dir/.pending.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
openssl genpkey -algorithm ED25519 -aes-256-cbc > "$tmp"
grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----' "$tmp"
(set -C; cat "$tmp" > "$key")
(set -C; cat "$tmp" > "$backup")
[[ ! "$key" -ef "$backup" ]] && cmp -s "$key" "$backup" || exit 1
echo 'Unlock the second copy to verify recovery.'
pin=$(openssl pkey -in "$backup" -pubout -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
[[ $pin =~ ^[a-f0-9]{64}$ ]]
printf 'Public SHA-256 fingerprint: %s\nLocal: %s\nBackup: %s\nNo GitHub changes made.\n' "$pin" "$key" "$backup"
