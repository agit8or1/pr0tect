#!/usr/bin/env python3
"""Prepare verified Build 27 additional packages and offline feed snapshots."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.request import urlopen

HERE=Path(__file__).parent
def download(url,target,maximum,digest=None):
    with urlopen(url,timeout=120) as src,target.open('xb') as dst:
        total=0
        while chunk:=src.read(1024*1024):
            total+=len(chunk)
            if total>maximum:raise ValueError('Oversized input: '+url)
            dst.write(chunk)
    if digest:
        with target.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=digest:
                raise ValueError('Digest differs from reviewed lock: '+target.name)

def main(output):
    root=Path(output).resolve()
    root.mkdir(parents=True,exist_ok=False)
    lock=HERE/'expanded-packages.lock.json'
    packages=json.loads(lock.read_text())
    shutil.copy2(lock,root/'packages.json')
    def get(p):
        target=root/(p['name']+'.deb')
        download(p['url'],target,100*1024*1024,p['sha256'])
        return target
    with ThreadPoolExecutor(4) as pool:
        files=list(pool.map(get,packages))
    for p in files:
        subprocess.run(['dpkg-deb','-x',str(p),str(root/'root')],check=True)
    snap=json.loads((HERE/'threat-snapshot-27.json').read_text())
    base='https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026'
    download(base+'.meta',root/'2026.meta',4096)
    meta=dict(line.split(':',1) for line in (root/'2026.meta').read_text().splitlines())
    if meta['sha256'].lower()!=snap['nvdSHA256']:
        raise ValueError('NVD snapshot changed; refresh/review lock for a new build')
    download(base+'.json.gz',root/'2026.json.gz',100*1024*1024)
    download('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
             root/'kev.json',8*1024*1024,snap['kevSHA256'])
    subprocess.run([sys.executable,str(HERE/'build-threat-db.py'),str(root)],check=True)
    result=json.loads((root/'threat.json').read_text())
    if any(result[k]!=snap[k] for k in ('nvdSHA256','nvdCount','kevSHA256','kevCount')):
        raise ValueError('Unexpected offline database contents')
if __name__=='__main__':
    main(sys.argv[1])
