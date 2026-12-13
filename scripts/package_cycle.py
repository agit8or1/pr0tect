"""Private QA of two archived commits in an isolated home. No publishing keys or downloads of builds."""
import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from check_demo_install import DemoInstall, ROOT, URL
from pr0tect.profile import Invalid
from pr0tect.publisher import sign, public, verify

BASE = '0629528881b68bdbd06a64d7f04397621015db5e'
BASE_TABLE = '74f3d18db3f46516bdbf44e4bc5ea14d45fda65867daef67b6ebdabb9419d4a9'
APP = ['pr0tect', 'examples', 'requirements.txt']


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT).decode().strip()


def table(files):
    h = hashlib.sha256()
    for path, data in sorted(files):
        h.update((path + '\0' + hashlib.sha256(data).hexdigest() + '\n').encode())
    return h.hexdigest()


def package(root, ref, expected, label):
    path = root / (label+'.zip')
    prefix = 'pr0tect-' + label + '/'
    git('archive','--format=zip','--prefix='+prefix,'-o',str(path),ref,*APP)
    with ZipFile(path) as archive:
        value = table((item.filename[len(prefix):], archive.read(item)) for item in archive.infolist()
                      if not item.is_dir())
    if value != expected:
        raise Invalid('Build table mismatch.')
    script = (ROOT/'scripts/lab_package.sh').read_text()
    script = re.sub(r"REVISION = '[0-9a-f]{40}'", "REVISION = '"+label+"'",script)
    script = re.sub(r"EXPECTED = '[0-9a-f]{64}'", "EXPECTED = '"+expected+"'",script)
    return path, script.encode()


def verify_cycle():
    import ensurepip
    import venv
    tip = git('rev-parse', 'HEAD')
    build = table((name, (ROOT/name).read_bytes()) for name in git('ls-files','--',*APP).splitlines())
    manifest = dict(commit=tip, tree=build, purpose='disposable-qa')
    signer = Ed25519PrivateKey.generate()
    signature = sign(signer,'build-qa',manifest)
    verify(public(signer),'build-qa',manifest,signature)
    for wrong, body in ((public(Ed25519PrivateKey.generate()),manifest),
                        (public(signer),dict(manifest,tree='0'*64))):
        try:
            verify(wrong,'build-qa',body,signature)
        except Invalid:
            continue
        raise AssertionError('Unsigned build accepted.')
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        base = package(home,os.environ.get('QA_PRIOR_REVISION', BASE),BASE_TABLE,BASE)
        current = package(home,'HEAD',build,tip)
        canary = home/'preserve'
        canary.write_bytes(os.urandom(64))
        original = canary.read_bytes()
        start = home/'.local/share/pr0tect-demo/start'
        for mode, (archive, installer), label in [
                ('fresh',base,BASE),('upgrade',current,tip),('reversal',base,BASE),('restored',current,tip)]:
            env = dict(os.environ,HOME=str(home),TMPDIR=str(home),PR0TECT_DEMO_ARCHIVE=str(archive))
            for key in ('DISPLAY','WAYLAND_DISPLAY','PYTHONPATH','VIRTUAL_ENV'):
                env.pop(key,None)
            if mode in ('reversal','restored'):
                env.update(PIP_NO_INDEX='1',PR0TECT_DEMO_ARCHIVE=str(home/'missing'))
            log = home/'output'
            with log.open('w') as out:
                process = subprocess.Popen(['bash'],stdin=subprocess.PIPE,stdout=out,
                                           stderr=subprocess.STDOUT,cwd=home,env=env,start_new_session=True)
                try:
                    with process.stdin:
                        process.stdin.write(installer)
                    deadline = time.monotonic()+180
                    while process.poll() is None and time.monotonic()<deadline and URL not in log.read_text():
                        time.sleep(.2)
                    if URL not in log.read_text():
                        raise RuntimeError('Package check failed during '+mode+' '+log.read_text()[-500:])
                    if not start.resolve().parent.name.startswith(label[:14]):
                        raise RuntimeError('Unexpected active version.')
                    DemoInstall().check_dashboard()
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid,signal.SIGINT)
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid,signal.SIGKILL)
                            process.wait()
                            raise
            if canary.read_bytes()!=original or list(home.rglob('*.sqlite3')):
                raise RuntimeError('Workspace preservation failed.')
            print('BUILD_CHECK',mode,label[:12],'passed',flush=True)
    print('QA_SIGNATURE',build,'verified, wrong issuer and altered manifest rejected',flush=True)


if __name__ == '__main__':
    verify_cycle()
