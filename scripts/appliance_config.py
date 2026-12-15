"""Generate cloud-init user data for a dedicated Ubuntu guest, without credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {'proxmox':'kvm', 'hyper-v':'microsoft', 'vmware':'vmware'}


def generate(platform):
    text = (ROOT/'docs/TEST_INSTALL.md').read_text()
    pinned = re.search(r'https://raw\.githubusercontent\.com/agit8or1/pr0tect/[0-9a-f]{40}/scripts/install-service\.sh',text)
    digest = hashlib.sha256((ROOT/'scripts/install-service.sh').read_bytes()).hexdigest()
    if not pinned or digest+'  ' not in text:
        raise ValueError('Check the installer pin before provisioning.')
    command = f"""set -euo pipefail
umask 077
test "$(systemd-detect-virt)" = {PLATFORMS[platform]}
test ! -e /etc/pr0tect
export DEBIAN_FRONTEND=noninteractive
f=$(mktemp)
trap 'rm -f "$f"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 --retry 3 {pinned.group()} -o "$f"
echo "{digest}  $f" | sha256sum -c -
bash "$f" >/var/log/pr0tect-install.log 2>&1
systemctl is-enabled --quiet pr0tect
systemctl is-active --quiet pr0tect
"""
    return '#cloud-config\npackage_update: true\npackages: [curl, ca-certificates]\nruncmd:\n  - '+json.dumps(['/bin/bash','-c',command])+'\n'


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform',choices=PLATFORMS)
    print(generate(parser.parse_args().platform),end='')
