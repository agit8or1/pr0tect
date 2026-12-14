"""Stage only checked application bytes for a disposable Linux container check."""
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


def check():
    image = subprocess.check_output(['docker','build','--quiet','-'],input=context(),timeout=240).decode().strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}',image):
        raise ValueError('Expected a local image digest.')
    result = subprocess.check_output(['docker','run',*RESTRICTIONS,image],timeout=45)
    demo = json.loads(result)
    if demo['mode'] != 'monitor' or len(demo['decisions']) != 3:
        raise ValueError('Unexpected gateway result.')
    print('Isolated container passed three loopback gateway decisions.')


if __name__ == '__main__':
    check()
