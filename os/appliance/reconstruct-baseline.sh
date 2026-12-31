#!/usr/bin/env bash
# Read-only reconstruction of the historical, hash-pinned ISO chain.
set -euo pipefail
umask 077
export LC_ALL=C GIT_TERMINAL_PROMPT=0
[[ $# == 1 ]] || { echo 'Expected output path' >&2; exit 2; }
out=$1
[[ ! -e "$out" && ! -L "$out" ]]
source_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
repo="$work/media"
git init -q "$repo"
git -C "$repo" remote add origin https://github.com/agit8or1/pr0tect.git
fetch_pin() {
  git -C "$repo" fetch --no-tags --depth=1 origin "$1"
  [[ $(git -C "$repo" rev-parse FETCH_HEAD) == "$1" ]]
}
verify() { printf '%s  %s\n' "$1" "$2" | sha256sum -c -; }
extract_bundle() {
  /usr/bin/python3 - "$1" "$2" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], 'r:') as archive:
    for member in archive.getmembers():
        if not (member.isfile() or member.isdir()):
            raise ValueError('Unexpected archive member type')
    archive.extractall(sys.argv[2], filter='data')
PY
}
fetch_pin d177d9f1717e9fceac94d41cdd127f9fffb589b7
old="$work/pr0tect-os-27.iso"
: > "$old"
for i in $(seq 0 107); do
  printf -v part '%03d' "$i"
  git -C "$repo" show "FETCH_HEAD:os/media/pr0tect-os-27.iso.$part" >> "$old"
done
verify 69802cc0cbcdcfec8619a6a12197423fb27bd3fc797779b599a0f257d70592c8 "$old"
fetch_pin 472113d005fc84c1f8501aaf717eeb4c5848a00f
mkdir "$work/28"
git -C "$repo" archive FETCH_HEAD os/media28 | tar -xf - -C "$work/28"
m="$work/28/os/media28"
cat "$m"/r2/part.* > "$work/media-delta.gz"
/usr/bin/python3 "$m/reconstruct.py" "$old" "$work/media-delta.gz" "$m/media-delta.json" "$work/base-r2.iso"
verify da62d2e5f08db04be11bf7c9f6e795feee5a931588fcf35a1e19991d18fcd3f9 "$work/base-r2.iso"
rm -- "$old" "$work/media-delta.gz"
cat "$m"/build28/part.* > "$work/bundle28.tar"
mkdir "$work/parts28" "$work/tmp28"
extract_bundle "$work/bundle28.tar" "$work/parts28"
/usr/bin/python3 "$m/restore28.py" "$work/base-r2.iso" "$work/parts28" "$work/tmp28" "$work/pr0tect-os-28.iso"
verify 6552aa87fbe92f5e4bb9039cfdadf0af7735395e38c9297fb221b3b40cc9b926 "$work/pr0tect-os-28.iso"
rm -rf -- "$work/28" "$work/parts28" "$work/tmp28" "$work/bundle28.tar" "$work/base-r2.iso"
fetch_pin e5773f935a8f1190aa255ae401eeb23f19949248
mkdir "$work/29"
git -C "$repo" archive FETCH_HEAD os/media29 | tar -xf - -C "$work/29"
m="$work/29/os/media29"
cat "$m"/part.* > "$work/bundle29.tar"
mkdir "$work/parts29" "$work/tmp29"
extract_bundle "$work/bundle29.tar" "$work/parts29"
/usr/bin/python3 "$m/restore29.py" "$work/pr0tect-os-28.iso" "$work/parts29" "$work/tmp29" "$work/pr0tect-os-29.iso"
verify d02a665bb7c188583d9a31849a66d7eb0ea957846a9a600476e9a5e18e6c9693 "$work/pr0tect-os-29.iso"
rm -rf -- "$work/29" "$work/parts29" "$work/tmp29" "$work/bundle29.tar" "$work/pr0tect-os-28.iso" "$repo"
m="$source_dir/media30"
cat "$m"/part.* > "$work/bundle30.tar"
mkdir "$work/parts30" "$work/tmp30"
extract_bundle "$work/bundle30.tar" "$work/parts30"
/usr/bin/python3 "$m/restore30.py" "$work/pr0tect-os-29.iso" "$work/parts30" "$work/tmp30" "$work/pr0tect-os-30.iso"
verify 21f412c0cb157e1611479ac3e06d1d323192f561f2d85e630c10bbfc77fce6a3 "$work/pr0tect-os-30.iso"
mv -- "$work/pr0tect-os-30.iso" "$out"
