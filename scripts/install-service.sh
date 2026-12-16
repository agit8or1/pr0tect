#!/usr/bin/env bash
# Fresh standalone preview on a dedicated Ubuntu/Debian systemd VM.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 && -d /run/systemd/system ]] || die 'Use sudo on a systemd VM.'
[[ $# -le 1 ]] || die 'Usage: sudo bash install-service.sh [VM_IPV4 | --repair]'
address=${1:-}
repair=0
if [[ $address == --repair ]]; then repair=1; fi
home=/var/lib/pr0tect
config=/etc/pr0tect
unit=/etc/systemd/system/pr0tect.service
cd /
if ((repair)); then
    [[ ! -e "$config/release-trust.json" && ! -L "$config/release-trust.json" ]] || die 'Signed update policy configured. Use Software updates or recover from a verified backup.'
    [[ -f "$unit" && -d "$config" && ! -L "$config" && -d "$home" && ! -L "$home" ]] || die 'Existing systemd installation required.'
    [[ $(systemctl show -p User --value pr0tect) == pr0tect ]] || die 'Unexpected service identity.'
    address=$(cat "$config/address")
    # Another wizard stored routes separately. Never silently drop active routes on upgrade.
    runuser -u pr0tect -- env -i PATH="$PATH" HOME="$home" python3 -I - <<'LEGACY'
from pathlib import Path
import sqlite3
database = Path.home() / 'web-services/routes.sqlite'
if database.exists():
    with sqlite3.connect(database.as_uri() + '?mode=ro',uri=True) as db:
        if db.execute('SELECT 1 FROM routes LIMIT 1').fetchone():
            raise SystemExit('Existing web-services routes detected. Plan migration before switching branches. Service unchanged.')
LEGACY
else
[[ ! -e /usr/local/sbin/pr0tect-admin && ! -L /usr/local/sbin/pr0tect-admin ]] || die 'Existing pr0tect-admin command found.'
cd /
[[ ! -e "$unit" && ! -L "$unit" && ! -e "$config" && ! -L "$config" && ! -e "$home" && ! -L "$home" ]] || die 'Existing installation found. Use Software updates or sudo systemctl status pr0tect.'
if getent passwd pr0tect >/dev/null || getent group pr0tect >/dev/null; then die 'Existing pr0tect account. Stop and check ownership.'; fi
if systemctl cat pr0tect.service >/dev/null 2>&1; then die 'Service name already in use.'; fi
if ! python3 -I -c 'import ensurepip, sqlite3, ssl, venv' 2>/dev/null || ! command -v curl >/dev/null || ! command -v openssl >/dev/null || ! command -v ip >/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends python3 python3-venv curl ca-certificates openssl iproute2
fi
address=$(python3 -I - "$address" <<'PY'
import ipaddress as ip, json, socket, subprocess, sys

private=[ip.IPv4Network(x) for x in ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']]
interfaces=json.loads(subprocess.check_output(['ip','-j','-4','address','show']))
if sys.argv[1]:
    addr=ip.IPv4Address(sys.argv[1])
else:
    found={r['local'] for i in interfaces if 'UP' in i.get('flags',[]) for r in i['addr_info']
           if r['scope']=='global' and any(ip.IPv4Address(r['local']) in n for n in private)}
    if len(found)!=1:
        sys.exit('Choose the management address from ip -br -4 address and pass it as the first argument.')
    addr=ip.IPv4Address(found.pop())
prefix=next((r['prefixlen'] for i in interfaces for r in i['addr_info'] if r['local']==str(addr)),None)
if prefix is None or not any(addr in n for n in private):
    sys.exit('Select a private IPv4 address assigned to this VM. Check ip -br -4 address.')
with socket.socket() as sock:
    sock.bind((str(addr),8787))
print(addr)
PY
)
fi
# Required by the live gateway. Never serve HTTPS without its native rule engine.
apt-get update
engine=libmodsecurity3
if apt-cache show libmodsecurity3t64 2>/dev/null | grep '^Package: libmodsecurity3t64$' >/dev/null; then
    engine=libmodsecurity3t64
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git iproute2 gnupg "$engine" modsecurity-crs certbot
[[ -r /etc/modsecurity/crs/crs-setup.conf ]] || die 'Install the distribution OWASP CRS configuration first.'
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
archive=''
if [[ -n ${PR0TECT_LOCAL_PACKAGE:-} ]]; then
    [[ $PR0TECT_LOCAL_PACKAGE == /* && -f "$PR0TECT_LOCAL_PACKAGE/source.zip" ]] || die 'Use an absolute private package directory containing source.zip and lab_package.sh.'
    install -m 0600 "$PR0TECT_LOCAL_PACKAGE/lab_package.sh" "$tmp/package"
    archive=$tmp/source.zip
else
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 --retry 2 \
 https://raw.githubusercontent.com/agit8or1/pr0tect/997f063bb19d341db943c0cc708f7e6c7a807274/scripts/lab_package.sh -o "$tmp/package"
fi
echo '881778f692c26026d084abc685ebb4dec69c7a51e6e1cb58eabe92563ef314c2  '"$tmp/package" | sha256sum -c -
if ((repair)); then
    old=$(runuser -u pr0tect -- readlink -f "$home/.local/share/pr0tect-demo/start")
    [[ $old == "$home"/.local/share/pr0tect-demo/*/run ]] || die 'Unexpected prior launcher.'
else
useradd --system --user-group --no-create-home --home-dir "$home" --shell /usr/sbin/nologin pr0tect
install -d -o pr0tect -g pr0tect -m 0700 "$home"
fi
if [[ -n $archive ]]; then
    install -m 0640 -o root -g pr0tect "$PR0TECT_LOCAL_PACKAGE/source.zip" "$archive"
    chgrp pr0tect "$tmp"
    chmod 0710 "$tmp"
fi
if ! runuser -u pr0tect -- env -i PATH="$PATH" HOME="$home" PR0TECT_DEMO_ARCHIVE="$archive" PR0TECT_INSTALL_ONLY=1 /bin/bash < "$tmp/package"; then
    echo "Package failed. No service started. The dedicated account and $home remain for inspection." >&2
    exit 1
fi
# Validate native rules as the unprivileged gateway before switching the running service.
if ! runuser -u pr0tect -- env -i PATH="$PATH" HOME="$home" /bin/bash -c '
    set -eu
    dir=$(dirname "$(readlink -f "$HOME/.local/share/pr0tect-demo/start")")
    cd "$dir/app"
    "$dir/env/bin/python" -EsB -c "from pathlib import Path; from pr0tect.waf_worker import Engine; Engine(Path(chr(47)))"
'; then
    if ((repair)); then runuser -u pr0tect -- ln -sfnT "$old" "$home/.local/share/pr0tect-demo/start"; fi
    die 'ModSecurity preflight failed. Check the installed OWASP CRS and permissions.'
fi
if ((repair)); then
    systemctl restart pr0tect.service
else
install -d -m 0750 -o root -g pr0tect "$config"
printf '%s\n' "$address" > "$config/address"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=$address" -addext "subjectAltName=IP:$address" -addext 'basicConstraints=critical,CA:FALSE' \
    -keyout "$config/dashboard.key" -out "$config/dashboard.crt"
chgrp pr0tect "$config"/*
chmod 0640 "$config"/*
cat > "$tmp/unit" <<'UNIT'
[Unit]
Description=pr0tect managed gateway
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
Type=simple
User=pr0tect
Group=pr0tect
WorkingDirectory=/var/lib/pr0tect
Environment=HOME=/var/lib/pr0tect
Environment=PR0TECT_SYSTEMD=1
ExecStart=/bin/bash /var/lib/pr0tect/.local/share/pr0tect-demo/start
Restart=always
RestartSec=15
TimeoutStopSec=45
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/pr0tect
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNIT
# Explicit opt-in for new installations. An existing unit is untouched during repair.
if [[ ${PR0TECT_BIND_443:-0} == 1 ]]; then
    sed -i 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nSocketBindDeny=ipv4:tcp:1-442\nSocketBindDeny=ipv4:tcp:444-1023\nSocketBindDeny=ipv4:udp:1-1023/' "$tmp/unit"
fi
install -m 0644 "$tmp/unit" "$unit"
cat > "$tmp/admin" <<'ADMIN'
#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { echo "Run with sudo." >&2; exit 1; }
cd /
exec runuser -u pr0tect -- env -i PATH="$PATH" HOME=/var/lib/pr0tect /bin/bash -c '
    set -eu
    umask 077
    dir=$(dirname "$(readlink -f "$HOME/.local/share/pr0tect-demo/start")")
    cd "$dir/app"
    exec "$dir/env/bin/python" -EsB -m pr0tect.operators "$@"
' pr0tect-admin "$@"
ADMIN
install -m 0755 "$tmp/admin" /usr/local/sbin/pr0tect-admin
systemctl daemon-reload
systemctl enable --now pr0tect.service
fi
install -d -o root -g pr0tect -m 0750 "$config/renewed"
cat > "$tmp/cert" <<'CERT'
#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || exit 1
lineage=${RENEWED_LINEAGE:-${1:-}}
[[ $lineage =~ ^/etc/letsencrypt/live/pr0tect-([a-z0-9][a-z0-9_-]{0,62})$ ]] || exit 0
name=${BASH_REMATCH[1]}
folder=/etc/pr0tect/renewed
temp=$(mktemp "$folder/.bundle.XXXXXXXX")
trap 'rm -f -- "$temp"' EXIT
openssl x509 -in "$lineage/fullchain.pem" -checkend 0 -noout >/dev/null
cat "$lineage/fullchain.pem" >"$temp"
openssl pkey -in "$lineage/privkey.pem" -outform PEM -passin pass: >>"$temp"
chown root:pr0tect "$temp"
chmod 0640 "$temp"
mv -fT "$temp" "$folder/$name.pem"
CERT
install -d /etc/letsencrypt/renewal-hooks/deploy
install -o root -g root -m 0755 "$tmp/cert" /etc/letsencrypt/renewal-hooks/deploy/pr0tect
systemctl enable --now certbot.timer
expected=$(sed -n "s/^REVISION = '\([0-9a-f]\{40\}\)'$/\1/p" "$tmp/package")
[[ $expected =~ ^[a-f0-9]{40}$ ]] || die 'Could not verify application build.'
url="https://$address:8787"
for i in {1..90}; do
    if curl -qfs --noproxy '*' --max-time 3 --cacert "$config/dashboard.crt" -D "$tmp/headers" "$url/" -o "$tmp/status" &&
       tr -d '\r' < "$tmp/headers" | grep -Fxi "X-Pr0tect-Gateway: $expected" >/dev/null &&
       curl -qfs --noproxy '*' --max-time 3 --cacert "$config/dashboard.crt" "$url/setup" -o "$tmp/setup" &&
       grep -Eq 'Set up pr0tect|Setup complete' "$tmp/setup" &&
       grep -Eq 'Administrator sign in|Set up pr0tect' "$tmp/status" &&
       [[ $(curl -qs --noproxy '*' --max-time 3 --cacert "$config/dashboard.crt" -o /dev/null -w '%{http_code}' "$url/api/state") == 401 ]]; then
        echo "pr0tect live gateway ${expected:0:10} verified on HTTPS port 8787"
        openssl x509 -in "$config/dashboard.crt" -noout -fingerprint -sha256
        runuser -u pr0tect -- env -i PATH="$PATH" HOME="$home" python3 -I - "$url" <<'ENROLLMENT'
from pathlib import Path
import hashlib
import secrets
import sqlite3
import sys
import time

with sqlite3.connect(Path.home() / 'operators.sqlite') as db:
    db.execute('BEGIN IMMEDIATE')
    users = db.execute("SELECT enabled,role FROM operators WHERE tenant='management'").fetchall()
    if any(enabled and role == 'admin' for enabled,role in users):
        print(sys.argv[1])
        print('Dashboard administrator enrolled. Sign in with your dashboard username, password and a new authenticator code.')
    elif users:
        print('No enabled administrator. Recover on the VM with sudo /usr/local/sbin/pr0tect-admin add NEW_NAME')
    elif sys.stdout.isatty():
        claim = secrets.token_urlsafe(32)
        db.execute('DELETE FROM setup')
        db.execute('INSERT INTO setup VALUES (?,?)', (hashlib.sha256(claim.encode()).digest(), time.time()+3600))
        db.commit()
        print('Verify the certificate fingerprint and open this private setup link within one hour.')
        print('Keep it private. Create your username, password and authenticator in the browser.')
        print(sys.argv[1] + '/setup#setup=' + claim)
    else:
        print('Use sudo /usr/local/sbin/pr0tect-admin setup-link on the private interactive VM console.')
ENROLLMENT
        exit 0
    fi
    sleep 1
done
if ((repair)); then
    runuser -u pr0tect -- ln -sfnT "$old" "$home/.local/share/pr0tect-demo/start"
    systemctl restart pr0tect.service
fi
die 'Startup check failed. Inspect sudo journalctl -u pr0tect -n 40 --no-pager.'
