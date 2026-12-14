"""Stage only checked application bytes for isolated Linux container checks."""
import argparse
import secrets
import time
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

from pr0tect.store import digest
from review_build import ROOT, RECORD, subject

RESTRICTIONS = (
    '--rm','--network=none','--read-only','--user=65532:65532','--cap-drop=ALL',
    '--security-opt=no-new-privileges=true','--pids-limit=64','--memory=512m','--cpus=1',
    '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777',
)


def context():
    manifest = subject()
    if manifest != json.loads(RECORD.read_bytes()):
        raise ValueError('Build inventory mismatch.')
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w') as archive:
        for name, checksum in dict(manifest['files'], Dockerfile=None).items():
            path = ROOT/('deploy/Dockerfile' if name == 'Dockerfile' else name)
            if path.is_symlink() or not path.is_file() or '..' in Path(name).parts:
                raise ValueError('Invalid build input.')
            content = path.read_bytes()
            if checksum is not None and digest(content) != checksum:
                raise ValueError('Build input changed.')
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o444
            archive.addfile(info,io.BytesIO(content))
    return buf.getvalue()


def build():
    image = subprocess.check_output(['docker','build','--quiet','-'],input=context(),timeout=240).decode().strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}',image):
        raise ValueError('Expected a local image digest.')
    return image


STATE = '/var/lib/pr0tect/private/lab'


def persistent_flags(volume):
    if not re.fullmatch(r'pr0tect-lab-[a-z0-9][a-z0-9-]{0,47}',volume):
        raise ValueError('Choose a dedicated pr0tect-lab- volume name.')
    return (*RESTRICTIONS,'--log-driver=none',
            f'--mount=type=volume,source={volume},target=/var/lib/pr0tect')


def interactive(image,volume,action):
    commands = {'init':['init'],'prepare':['gateway-lab','--prepare','--once'],
                'check':['gateway-lab','--once'],'serve':['gateway-lab']}
    options = ['--health-cmd=python -m pr0tect.persistent_lab','--health-interval=60s',
               '--health-timeout=10s','--health-retries=2'] if action=='serve' else []
    command = ['docker','run','-it',*persistent_flags(volume),*options,image,
               '--state',STATE,'--as','atlas/operator',*commands[action]]
    subprocess.run(command,check=True)


# Test harness only. Credentials enter over stdin, never through image layers,
# arguments, Docker environment or a mounted host file.
FIXTURE = """
import json,sys,time
from pathlib import Path
from pr0tect.access import Login,totp
from pr0tect.store import initialize,open_inventory
from pr0tect.__main__ import arguments,execute
state = Path(sys.argv[1])
setup = sys.argv[2]=='prepare'
password,secret = json.load(sys.stdin)
seed = bytes.fromhex(secret)
if time.time()%30 > 25:
    time.sleep(31-time.time()%30)
login = Login('atlas','operator',password,totp(seed,int(time.time())//30))
args = arguments(['--state',str(state),'gateway-lab','--once']+(['--prepare'] if setup else []))
if setup:
    result = initialize(state,'atlas',login,seed,on_enroll=lambda inv: execute(args,inv))
else:
    with open_inventory(state,login) as inv:
        result = execute(args,inv)
print(json.dumps(result))
"""


def restart_check(image):
    volume = 'pr0tect-lab-'+secrets.token_hex(16)
    credentials = json.dumps([secrets.token_hex(24),secrets.token_hex(20)]).encode()
    def launch(action):
        result = subprocess.check_output(['docker','run','-i',*persistent_flags(volume),
            '--entrypoint=python',image,'-c',FIXTURE,STATE,action],input=credentials,timeout=45)
        return json.loads(result)
    created = subprocess.check_output(['docker','volume','create',volume],timeout=15).decode().strip()
    if created!=volume:
        raise ValueError('Unexpected temporary volume.')
    try:
        first = launch('prepare')
        # A new authenticator step is required when reopening the workspace.
        time.sleep(31-time.time()%30)
        second = launch('check')
        if (first['starts']!=1 or second['starts']!=2 or first['certificate']!=second['certificate']
                or any((r['address'],r['mode'],r['profile_revision'],r['policy_revision'],
                        r['status'],r['refused'],r['stopped'])!=('127.0.0.1','monitor',1,1,200,421,True)
                       for r in (first,second))):
            raise ValueError('Restarted gateway failed its persistence check.')
    finally:
        subprocess.run(['docker','volume','rm',volume],check=True,timeout=15,stdout=subprocess.DEVNULL)
    print('Two isolated containers verified the same identity, revisions and startup history.')


def check():
    image = build()
    result = subprocess.check_output(['docker','run',*RESTRICTIONS,image],timeout=45)
    demo = json.loads(result)
    if demo['mode'] != 'monitor' or len(demo['decisions']) != 3:
        raise ValueError('Unexpected gateway result.')
    print('Isolated container passed three loopback gateway decisions.')
    restart_check(image)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--volume')
    parser.add_argument('--action',choices=['init','prepare','check','serve'])
    args = parser.parse_args()
    if bool(args.action)!=bool(args.volume):
        parser.error('Supply both --action and --volume for the persistent lab.')
    if args.volume:
        persistent_flags(args.volume)
        interactive(build(),args.volume,args.action)
    else:
        check()
