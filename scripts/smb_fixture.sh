#!/bin/bash
# Build the pinned mock filesystem on Linux, restricted to IPv4 loopback.
set -euo pipefail
cd "$1"
test "$(git rev-parse HEAD)" = 6923153c5ee8feb054649b1dbd02d5d70c24e33b
git diff --quiet HEAD --
src=$PWD
out=$(mktemp -d)
cd "$out"
sed -E '/^#define HAVE_(SOCKADDR_LEN|SOCK_SIN_LEN|SYS__IOVEC_H|GSSAPI_GSSAPI_H)/d' "$src/include/apple/config.h" > config.h
echo '#define HAVE_DEV_URANDOM 1' >> config.h
sed 's/serv_addr.sin_addr.s_addr = INADDR_ANY;/serv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);/' "$src/lib/socket.c" > socket.c
grep -q 'htonl(INADDR_LOOPBACK)' socket.c
flags=(-I. -I"$src/include" -I"$src/include/smb2" -I"$src/lib" -DHAVE_CONFIG_H -D_U_= -D_GNU_SOURCE)
for file in $(grep -oE '[a-zA-Z0-9_-]+\.c\b' "$src/lib/Makefile.am"|sort -u); do
  if [[ "$file" != socket.c ]]; then gcc "${flags[@]}" -c "$src/lib/$file"; fi
done
gcc "${flags[@]}" -c socket.c
gcc "${flags[@]}" "$src/examples/smb2-server-sync.c" ./*.o -o server
sed -e "s/is_finished = 1;/if (status) exit(11); is_finished = 1;/" -e "s/if (smb2_service(smb2, pfd.revents) < 0) {/if (smb2_service(smb2, pfd.revents) < 0 \&\& !is_finished) { exit(12);/" "$src/examples/smb2-ls-async.c" > listing.c
gcc "${flags[@]}" listing.c ./*.o -o client
echo "$out"
