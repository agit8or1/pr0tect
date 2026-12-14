#!/usr/bin/env bash
# Fresh standalone preview on a dedicated Ubuntu/Debian systemd VM.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 && -d /run/systemd/system ]] || die 'Use sudo on a systemd VM.'
[[ $# -le 2 ]] || die 'Usage: sudo bash install-service.sh [VM_IPV4 [CLIENT_CIDR]]'
address=${1:-}
repair=0
if [[ $address == --repair ]]; then repair=1; fi
home=/var/lib/pr0tect
config=/etc/pr0tect
unit=/etc/systemd/system/pr0tect.service
cd /
if ((repair)); then
    [[ -f "$unit" && -d "$config" && ! -L "$config" && -d "$home" && ! -L "$home" ]] || die 'Existing systemd installation required.'
    [[ $(systemctl show -p User --value pr0tect) == pr0tect ]] || die 'Unexpected service identity.'
    address=$(cat "$config/address")
    workstation=${2:-}
    if [[ -z $workstation ]]; then
        read -r -p "Private IPv4 of the workstation running your browser (not the VM): " workstation </dev/tty
    fi
    clients=$(python3 -I - "$address" "$workstation" "$config/clients" <<'PYCODE'
import ipaddress as ip, sys, pathlib
private=[ip.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
addr, client=map(ip.IPv4Address,sys.argv[1:3])
nets=[ip.IPv4Network(x) for x in pathlib.Path(sys.argv[3]).read_text().splitlines() if x]
if not all(any(a in n for n in private) for a in (addr,client)) or not all(any(r.subnet_of(n) for n in private) for r in nets):
    sys.exit('Use a private IPv4 client and valid existing private networks.')
if not any(client in n for n in nets):
    nets.append(ip.IPv4Network((client,32)))
if not 1 <= len(nets) <= 32:
    sys.exit('Too many client networks.')
print(*nets, sep='\n')
PYCODE
)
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
selection=$(python3 -I - "$address" "${2:-}" <<'PY'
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
network=ip.IPv4Network(sys.argv[2] or (addr,prefix), strict=bool(sys.argv[2]))
if not any(network.subnet_of(n) for n in private):
    sys.exit('Choose a private client CIDR.')
with socket.socket() as sock:
    sock.bind((str(addr),8787))
print(addr,network)
PY
)
read -r address clients <<< "$selection"
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 --retry 2 \
 https://raw.githubusercontent.com/agit8or1/pr0tect/b71105b6bf4041b5dff984cadc7078019f012ab4/scripts/lab_package.sh -o "$tmp/package"
echo 'bc272e424b48971b215e8d9f4d0465cd599adbcb48c7c686bb9c277755199864  '"$tmp/package" | sha256sum -c -
if ((repair)); then
    cp "$config/clients" "$tmp/before"
    old=$(runuser -u pr0tect -- readlink -f "$home/.local/share/pr0tect-demo/start")
    [[ $old == "$home"/.local/share/pr0tect-demo/*/run ]] || die 'Unexpected prior launcher.'
else
useradd --system --user-group --no-create-home --home-dir "$home" --shell /usr/sbin/nologin pr0tect
install -d -o pr0tect -g pr0tect -m 0700 "$home"
fi
if ! runuser -u pr0tect -- env -i PATH="$PATH" HOME="$home" PR0TECT_INSTALL_ONLY=1 /bin/bash < "$tmp/package"; then
    echo "Package failed. No service started. The dedicated account and $home remain for inspection." >&2
    exit 1
fi
if ((repair)); then
    printf '%s\n' "$clients" > "$tmp/clients"
    install -o root -g pr0tect -m 0640 "$tmp/clients" "$config/clients"
    systemctl restart pr0tect.service
else
install -d -m 0750 -o root -g pr0tect "$config"
printf '%s\n' "$address" > "$config/address"
printf '%s\n' "$clients" > "$config/clients"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=$address" -addext "subjectAltName=IP:$address" -addext 'basicConstraints=critical,CA:FALSE' \
    -keyout "$config/dashboard.key" -out "$config/dashboard.crt"
chgrp pr0tect "$config"/*
chmod 0640 "$config"/*
cat > "$tmp/unit" <<'UNIT'
[Unit]
Description=pr0tect private preview dashboard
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
url="https://$address:8787"
for i in {1..90}; do
    if curl -qfs --noproxy '*' --max-time 3 --cacert "$config/dashboard.crt" "$url/" -o "$tmp/status" &&
       grep -q 'Administrator sign in' "$tmp/status" &&
       [[ $(curl -qs --noproxy '*' --max-time 3 --cacert "$config/dashboard.crt" -o /dev/null -w '%{http_code}' "$url/api/state") == 401 ]]; then
        echo "pr0tect ready at $url"
        openssl x509 -in "$config/dashboard.crt" -noout -fingerprint -sha256
        if ((repair)); then echo 'Sign in with your existing account and a fresh MFA code.'; exit 0; fi
        echo 'Enroll the first account using sudo /usr/local/sbin/pr0tect-admin add admin'
        exit 0
    fi
    sleep 1
done
if ((repair)); then
    install -o root -g pr0tect -m 0640 "$tmp/before" "$config/clients"
    runuser -u pr0tect -- ln -sfnT "$old" "$home/.local/share/pr0tect-demo/start"
    systemctl restart pr0tect.service
fi
die 'Startup check failed. Inspect sudo journalctl -u pr0tect -n 40 --no-pager.'
