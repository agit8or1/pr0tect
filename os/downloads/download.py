"""Retrieve Build 17 lab media into the current directory without overwriting files."""
import argparse
import hashlib
import os
from pathlib import Path
import tempfile
from urllib.request import urlopen

BASE = 'https://raw.githubusercontent.com/agit8or1/pr0tect/694835c9028694a8ecb3b03b6a3d5473613a7d45/os/media/'
CHUNK = 4194304
FILES = {'iso': ('pr0tect-os-17.iso', 83963904), 'upgrade': ('pr0tect-17.p0u', 53057330)}


def retrieve(kind):
    name, size = FILES[kind]
    hashes = Path(__file__).with_name('SHA256SUMS').read_text(encoding='ascii')
    expected = {n: h for h, n in map(str.split, hashes.splitlines())}[name]
    target = Path(name)
    if target.exists():
        raise FileExistsError(name)
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(dir='.') as folder:
        temp = Path(folder) / name
        with temp.open('xb') as out:
            for i, pos in enumerate(range(0, size, CHUNK)):
                count = min(CHUNK, size - pos)
                with urlopen(f'{BASE}{name}.{i:02d}', timeout=90) as response:
                    data = response.read(count + 1)
                if len(data) != count:
                    raise ValueError(f'Wrong size for part {i}')
                digest.update(data)
                out.write(data)
        if digest.hexdigest() != expected:
            raise ValueError('SHA-256 mismatch')
        os.link(temp, target)
    print('Verified', target.resolve(), digest.hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=FILES)
    retrieve(parser.parse_args().kind)
