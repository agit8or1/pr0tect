"""Opt-in native interoperability checks on disposable Linux workers."""
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import tempfile
import unittest

from desktop.run import summary
from pr0tect.relay import LOCAL,Relay

ROOT = Path(__file__).resolve().parents[1]


def selected(name):
    if os.getenv('PR0TECT_NATIVE_LAB')==name:
        return True
    if not all(os.getenv(key)==expected for key,expected in {
            'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Linux',
            'GITHUB_EVENT_NAME':'push','GITHUB_REPOSITORY':'agit8or1/pr0tect',
            'GITHUB_REF':'refs/heads/codex/p1-service-inventory'}.items()):
        return False
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    return f'[verify {name}]' in (event.get('head_commit') or {}).get('message','')


def native(name,files,*,timeout=70):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w:gz',format=tarfile.USTAR_FORMAT) as archive:
        for source,dest in files.items():
            path = ROOT/source
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(ROOT):
                raise ValueError('Invalid fixture input')
            content = path.read_bytes()
            info = tarfile.TarInfo(dest)
            info.size = len(content)
            info.mode = 0o444
            archive.addfile(info,io.BytesIO(content))
    with tempfile.TemporaryDirectory() as folder:
        receipt = Path(folder)/'image'
        build = subprocess.run(['docker','build','--progress=plain','--iidfile',str(receipt),'-'],
                input=stream.getvalue(),timeout=210,capture_output=True)
        if build.returncode:
            for line in build.stderr.decode(errors='replace').splitlines()[-40:]:
                print(line[:300])
            build.check_returncode()
        image = receipt.read_text().strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}',image):
        raise RuntimeError('Unexpected build output')
    tag = 'pr0tect-'+name+'-'+secrets.token_hex(8)
    network = ['--add-host=portal.atlas.example:127.0.0.1'] if name=='nextcloud' else []
    try:
        subprocess.run(['docker','run',*network,'--rm','--name',tag,'--network=none','--read-only',
            '--user=65532:65532','--cap-drop=ALL','--security-opt=no-new-privileges=true',
            '--pids-limit=192','--memory=1g','--cpus=2',
            '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777',image],timeout=timeout,check=True)
    finally:
        subprocess.run(['docker','rm','-f',tag],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)


class Native(unittest.TestCase):
    def test_no_inferred_authentication(self):
        relay = Relay('tcp',13389,allow=[LOCAL])
        relay.stats.update(admitted=1,denied=1)
        relay.sessions[(LOCAL,18000)] = object()
        self.assertEqual(summary(relay,2.5),dict(admitted=1,denied=1,active=1,duration_ms=2500,
                        authentication='unknown',desktop_inspection=False))

    @unittest.skipUnless(selected('rdp'),'Opt-in native RDP lab')
    def test_rdp(self):
        native('rdp',{'scripts/desktop/Dockerfile':'Dockerfile','scripts/desktop/run.py':'run.py',
                      **{'pr0tect/'+f:'pr0tect/'+f for f in ('__init__.py','profile.py','relay.py')}},timeout=150)

    @unittest.skipUnless(selected('wordpress'),'Opt-in WordPress lab')
    def test_wordpress(self):
        files = {'scripts/wordpress/'+f:f for f in ('Dockerfile','run.py','wp-config.php','install.php')}
        files.update({'scripts/lab_support.py':'lab_support.py','requirements.txt':'requirements.txt'})
        files.update({p:p for p in subprocess.check_output(['git','ls-files','-z','pr0tect','examples'],
                      cwd=ROOT).decode().rstrip('\0').split('\0')})
        native('wordpress',files,timeout=100)

    @unittest.skipUnless(selected('nextcloud'),'Opt-in Nextcloud lab')
    def test_nextcloud(self):
        files = {'scripts/nextcloud/'+f:f for f in ('Dockerfile','run.py','router.php')}
        files.update({'scripts/lab_support.py':'lab_support.py','requirements.txt':'requirements.txt',
                      'scripts/wordpress/run.py':'web_lab.py'})
        files.update({p:p for p in subprocess.check_output(['git','ls-files','-z','pr0tect','examples'],
                      cwd=ROOT).decode().rstrip('\0').split('\0')})
        native('nextcloud',files,timeout=210)

    @unittest.skipUnless(selected('vpn'),'Opt-in OpenVPN lab')
    def test_vpn(self):
        files = {'scripts/vpn/'+f:f for f in ('Dockerfile','run.py')}
        files['requirements.txt'] = 'requirements.txt'
        files.update({p:p for p in subprocess.check_output(['git','ls-files','-z','pr0tect'],
                      cwd=ROOT).decode().rstrip('\0').split('\0')})
        native('vpn',files)

    @unittest.skipUnless(selected('wireguard'),'Opt-in WireGuard lab')
    def test_wireguard(self):
        files = {'scripts/wireguard/'+f:f for f in ('Dockerfile','run.py','pair.go')}
        files.update({'pr0tect/'+f:'pr0tect/'+f for f in ('__init__.py','profile.py','relay.py')})
        native('wireguard',files)

    @unittest.skipUnless(selected('ipsec'),'Opt-in ESP-in-UDP lab')
    def test_ipsec(self):
        files = {'scripts/ipsec/'+f:f for f in ('Dockerfile','run.py')}
        files['requirements.txt'] = 'requirements.txt'
        files.update({'pr0tect/'+f:'pr0tect/'+f for f in ('__init__.py','profile.py','relay.py')})
        native('ipsec',files)

    def test_null_device_only(self):
        from vpn.run import arguments
        for proto in ('tcp','udp'):
            for role in ('server','client'):
                args = arguments(role,proto,18548)
                self.assertEqual(args[args.index('--dev')+1],'null')
                self.assertIn('--route-noexec',args)
                self.assertIn('--ifconfig-noexec',args)
                self.assertIn(LOCAL,args)
                self.assertNotIn('--pull',args)

    def test_docker_input_is_a_compressed_file_archive(self):
        from unittest.mock import patch
        def command(args,**kwargs):
            if args[1]=='build':
                Path(args[args.index('--iidfile')+1]).write_text('sha256:'+'a'*64)
            return subprocess.CompletedProcess(args,0)
        with patch('subprocess.run',side_effect=command) as run:
            native('rdp',{'scripts/desktop/Dockerfile':'Dockerfile'})
        data = run.call_args_list[0].kwargs['input']
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
            self.assertEqual(archive.getnames(),['Dockerfile'])
            self.assertEqual(archive.extractfile('Dockerfile').read(),(ROOT/'scripts/desktop/Dockerfile').read_bytes())
