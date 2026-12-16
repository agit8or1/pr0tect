"""Opt-in, unprivileged ClamAV runtime for Ubuntu 24.04 amd64 gateways."""
import asyncio
import hashlib
import os
from pathlib import Path
import platform
import shutil
import tempfile
from urllib.request import urlopen

VERSION='1.5.5+dfsg-0ubuntu0.24.04.1'
BASE='https://security.ubuntu.com/ubuntu/pool/main/c/clamav/'
# Pinned to Ubuntu noble-security package metadata. Never execute maintainer scripts.
PACKAGES={
    'clamav-base':('all','60c3c6b5ffd2a621a955994d49c659a3489203450fc6cbbfb74f4ec5ca1c3d86'),
    'libclamav12':('amd64','aea2164ab9c887f1719d22ff9d6a945481e9a7fc92b0e3247c2c75d4d603fbad'),
    'clamav-freshclam':('amd64','76e03ea632b8f8de86b7c91eacedaab0e1372a952a51b6016a3a8d30bdc72d20')}
LIB='usr/lib/x86_64-linux-gnu'
FILES={
    'usr/bin/freshclam':'aa960dc6b7eb39af716de0012b8281e37ec875d04e1d7ee7d53d3ce63d422ab8',
    'etc/clamav/certs/clamav.crt':'60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d',
    LIB+'/libclamav.so.12':'0857bd5edd7532ad285086a2775875b1bff4b8475fc638cbc5568fde31ed35ac',
    LIB+'/libfreshclam.so.4':'7f20c5ba5a366da9d0eb8908799b9bc34cb64d77ebc3000d483ed15f9281a6a2'}


def memory_available():
    # A measured worker occupies about 1 GiB. Allow headroom during replacement.
    try:
        available=next(int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines()
                       if line.startswith('MemAvailable:'))
        limits=Path('/sys/fs/cgroup')
        if (limits/'memory.max').exists():
            maximum=(limits/'memory.max').read_text().strip()
            if maximum.isdecimal():
                available=min(available,int(maximum)-int((limits/'memory.current').read_text()))
        return available>=1536*1024*1024
    except (StopIteration,OSError,ValueError):
        return False


def supported():
    info=platform.freedesktop_os_release()
    return info.get('ID')=='ubuntu' and info.get('VERSION_ID')=='24.04' and platform.machine()=='x86_64'


def check(root):
    for path,digest in FILES.items():
        with (root/path).open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=digest:
                raise ValueError('Unverified runtime')


def download(name,folder):
    arch,digest=PACKAGES[name]
    with urlopen(BASE+f'{name}_{VERSION}_{arch}.deb',timeout=45) as response:
        data=response.read((20<<20)+1)
        if not response.url.startswith('https://') or hashlib.sha256(data).hexdigest()!=digest:
            raise ValueError('Unexpected package')
    path=folder/(name+'.deb')
    path.write_bytes(data)
    return path


async def run(*cmd,env=None,timeout=60):
    proc=await asyncio.create_subprocess_exec(*cmd,env=env,stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
    try:
        if await asyncio.wait_for(proc.wait(),timeout):
            raise OSError('Command failed')
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()


async def runtime(base):
    if not supported():
        raise ValueError('Unsupported platform')
    root=base/('runtime-'+VERSION)
    if not root.exists():
        with tempfile.TemporaryDirectory(dir=base) as temp:
            folder=Path(temp)
            for name in PACKAGES:
                path=await asyncio.to_thread(download,name,folder)
                await run('/usr/bin/dpkg-deb','--extract',str(path),str(folder/'runtime'))
            await asyncio.to_thread(check,folder/'runtime')
            os.rename(folder/'runtime',root)
    await asyncio.to_thread(check,root)
    return root


def environment(root):
    return dict(PATH='/usr/bin:/bin',LD_LIBRARY_PATH=str(root/LIB),LANG='C')


def stage(base,current):
    if shutil.disk_usage(base).free<512<<20:
        raise OSError('Insufficient free space')
    folder=Path(tempfile.mkdtemp(prefix='database-',dir=base))
    if current:
        for file in current.iterdir():
            if file.suffix in ('.cvd','.sign') and file.is_file() and not file.is_symlink():
                shutil.copyfile(file,folder/file.name)
    if (base/'freshclam.dat').is_file():
        shutil.copyfile(base/'freshclam.dat',folder/'freshclam.dat')
    return folder


async def sync(base,root,folder):
    # Download into a disposable directory. The worker verifies detached signatures
    # and compiles the full candidate before its path is committed.
    cfg=folder/'freshclam.conf'
    certs=root/'etc/clamav/certs'
    cfg.write_text(f'DatabaseDirectory {folder}\nDatabaseMirror database.clamav.net\n'
                   f'CVDCertsDirectory {certs}\nScriptedUpdates no\nTestDatabases no\n')
    try:
        await run(str(root/'usr/bin/freshclam'),'--config-file='+str(cfg),env=environment(root),timeout=360)
    finally:
        if (folder/'freshclam.dat').is_file():
            os.replace(folder/'freshclam.dat',base/'freshclam.dat')
