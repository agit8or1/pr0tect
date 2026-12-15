"""Build pinned Ubuntu cloud-init data or a NoCloud seed ISO for one dedicated VM."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {'proxmox':'kvm', 'hyper-v':'microsoft', 'vmware':'vmware'}
CHECK = '/usr/local/sbin/pr0tect-guest-check'
PIN = '/usr/local/share/pr0tect/guest.json'


def public_key(path):
    raw = path.read_bytes()
    if len(raw) > 4096 or len(raw.splitlines()) != 1:
        raise ValueError('Supply one Ed25519 SSH public key.')
    fields = raw.split()
    if len(fields) < 2 or fields[0] != b'ssh-ed25519':
        raise ValueError('Expected an Ed25519 SSH public key.')
    blob = base64.b64decode(fields[1], validate=True)
    if len(blob) != 51 or not blob.startswith(b'\0\0\0\x0bssh-ed25519\0\0\0 '):
        raise ValueError('Invalid Ed25519 public key.')
    return 'ssh-ed25519 '+base64.b64encode(blob).decode()


def generate(platform, key=None):
    text = (ROOT/'docs/TEST_INSTALL.md').read_text()
    digest = hashlib.sha256((ROOT/'scripts/install-service.sh').read_bytes()).hexdigest()
    pattern = r'https://raw\.githubusercontent\.com/agit8or1/pr0tect/[0-9a-f]{40}/scripts/install-service\.sh'
    urls = [m.group() for line in text.splitlines() if digest+'  ' in line and (m:=re.search(pattern,line))]
    if not urls or len(set(urls)) != 1:
        raise ValueError('Check the installer pin before provisioning.')
    subject = json.loads((ROOT/'docs/build-subject.json').read_bytes())
    source = (ROOT/'scripts/lab_package.sh').read_text()
    for name, field, size in [('REVISION','revision',40),('EXPECTED','package_sha256',64)]:
        if not re.fullmatch('[0-9a-f]{%d}'%size, subject[field]) or f"{name} = '{subject[field]}'" not in source:
            raise ValueError('Mismatched package inventory.')
    pin = dict(platform=platform, family=PLATFORMS[platform], revision=subject['revision'],
               package_sha256=subject['package_sha256'], first_boot='FIRST_BOOT')
    command = f"""set -euo pipefail
umask 077
test "$(systemd-detect-virt)" = {PLATFORMS[platform]}
test ! -e /etc/pr0tect
export DEBIAN_FRONTEND=noninteractive
f=$(mktemp)
trap 'rm -f "$f"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 120 --retry 3 {urls[0]} -o "$f"
echo "{digest}  $f" | sha256sum -c -
bash "$f" >/var/log/pr0tect-install.log 2>&1
boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -d' ' -f1)
sed -i "s/FIRST_BOOT/$boot/" {PIN}
chmod 0644 {PIN}
runuser -u pr0tect -- /usr/bin/python3 -I {CHECK} fresh
"""
    def file(path, content):
        return dict(path=path, owner='root:root', permissions='0644', encoding='b64',
                    content=base64.b64encode(content).decode())
    config = dict(package_update=True, packages=['curl','ca-certificates'],
                  write_files=[file(CHECK,(ROOT/'scripts/appliance_check.py').read_bytes()),
                               file(PIN,json.dumps(pin).encode())],
                  runcmd=[['/bin/bash','-c',command]])
    if key:
        config.update(ssh_pwauth=False, disable_root=True, ssh_authorized_keys=[public_key(key)])
    return '#cloud-config\n'+json.dumps(config, indent=2)+'\n'


def seed(platform, key, target):
    import pycdlib
    data = generate(platform, key).encode()
    instance = 'pr0tect-'+secrets.token_hex(12)
    meta = json.dumps({'instance-id':instance,'local-hostname':instance}).encode()
    files = [('USER_DAT.;1','user-data',data), ('META_DAT.;1','meta-data',meta)]
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        path = Path(temp)/'seed.iso'
        image = pycdlib.PyCdlib()
        image.new(vol_ident='CIDATA', rock_ridge='1.09', joliet=3)
        for iso, name, content in files:
            image.add_fp(io.BytesIO(content),len(content),iso_path='/'+iso,rr_name=name,joliet_path='/'+name)
        image.write(str(path))
        image.close()
        path.chmod(0o600)
        image = pycdlib.PyCdlib()
        image.open(str(path))
        try:
            for _, name, content in files:
                out = io.BytesIO()
                image.get_file_from_iso_fp(out,rr_path='/'+name)
                if out.getvalue() != content:
                    raise ValueError('Seed verification failed.')
        finally:
            image.close()
        os.link(path,target)
        return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform',choices=PLATFORMS)
    parser.add_argument('--ssh-public-key',type=Path)
    parser.add_argument('--iso',type=Path)
    args=parser.parse_args()
    try:
        if args.iso:
            if not args.ssh_public_key:
                parser.error('Supply --ssh-public-key for private VM access.')
            print(seed(args.platform,args.ssh_public_key,args.iso),args.iso)
        else:
            print(generate(args.platform,args.ssh_public_key),end='')
    except ImportError:
        parser.error('ISO creation needs pycdlib. Install the media requirements in a private environment.')
    except (ValueError,OSError,KeyError):
        parser.error('Check installer pins, public key and output folder. Use a new filename.')
