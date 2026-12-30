"""Retrieve Build 19 lab media into the current directory without overwriting files."""
import argparse
import hashlib
import os
from pathlib import Path
import tempfile
from urllib.request import urlopen

BASE = 'https://raw.githubusercontent.com/agit8or1/pr0tect/12191ef5617fd6dc0275157c81b413ae7d191c75/os/media/'
CHUNK = 4194304
FILES = {'iso': ('pr0tect-os-19.iso', 83968000), 'upgrade': ('pr0tect-20.p0u', 53062238)}


def retrieve(kind):
    name, size = FILES[kind]
    hashes = Path(__file__).with_name('SHA256SUMS-19').read_text(encoding='ascii')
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
