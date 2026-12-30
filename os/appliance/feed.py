"""Offline management host. No credentials, model calls or internet access on the firewall."""
import argparse
import datetime
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import time
import urllib.request
import zlib

BASE='https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'
ID=re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')


def require(condition,message):
    if not condition:
        raise ValueError(message)


def fetch(year,suffix,limit):
    url=BASE+str(year)+suffix
    with urllib.request.urlopen(url,timeout=120) as response:
        require(response.url==url,'Unexpected redirect')
        data=response.read(limit+1)
        require(len(data)<=limit,'Oversize feed')
        return data


def records(packed,size,digest):
    """Stream annual NVD documents. Callers must roll back on any late validation failure."""
    import io
    import codecs
    decoder=json.JSONDecoder()
    utf=codecs.getincrementaldecoder('utf8')()
    sha=hashlib.sha256()
    length=count=0
    buf=''
    header=None
    end=False
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as stream:
        while True:
            chunk=stream.read(256*1024)
            length+=len(chunk)
            require(length<=size,'Expanded size exceeded')
            sha.update(chunk)
            buf+=utf.decode(chunk,final=not chunk)
            require(len(buf)<32_000_000,'Oversized record')
            if header is None:
                m=re.search(r'"vulnerabilities"\s*:\s*\[',buf)
                require(m,'Missing vulnerability array')
                header=json.loads(buf[:m.end()]+']}')
                require(header['version']=='2.0' and header['startIndex']==0,'Unexpected feed')
                buf=buf[m.end():]
            while not end:
                buf=buf.lstrip()
                if not buf:
                    break
                if buf.startswith(']'):
                    end=True
                    break
                start=0
                if count:
                    require(buf.startswith(','),'Invalid separator')
                    start=re.match(r',\s*',buf).end()
                try:
                    item,offset=decoder.raw_decode(buf,start)
                except json.JSONDecodeError:
                    break
                yield item['cve'],buf[start:offset]
                count+=1
                buf=buf[offset:]
            if not chunk:
                break
    require(length==size and sha.hexdigest()==digest,'NVD digest mismatch')
    require(end and re.fullmatch(r'\]\s*\}\s*',buf) and count==header['totalResults']>0,'Incomplete feed')


def sync(path,years,mirror=None):
    """Single transaction for an entire refresh, including all yearly replacements."""
    db=sqlite3.connect(path)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS revisions(year INTEGER PRIMARY KEY, digest TEXT, modified TEXT)')
        db.execute('CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY,year INTEGER,status TEXT,record BLOB)')
        db.execute('CREATE INDEX IF NOT EXISTS by_year ON cve(year)')
        db.execute('BEGIN IMMEDIATE')
        for year in years:
            def read(suffix,limit):
                if mirror is None:
                    return fetch(year,suffix,limit)
                p=mirror/(str(year)+suffix)
                require(p.stat().st_size<=limit,'Oversize mirror file')
                return p.read_bytes()
            meta=dict(line.split(':',1) for line in read('.meta',4096).decode().splitlines() if ':' in line)
            digest=meta['sha256'].lower()
            date=datetime.datetime.fromisoformat(meta['lastModifiedDate']).timestamp()
            old=db.execute('SELECT digest,modified FROM revisions WHERE year=?',(year,)).fetchone()
            if old and old[0]==digest:
                continue
            require(not old or float(old[1])<date,'Stale or conflicting metadata')
            size=int(meta['size'])
            require(0<size<=1_500_000_000,'Invalid size')
            packed=read('.json.gz',100_000_000)
            require(len(packed)==int(meta['gzSize']),'Compressed size mismatch')
            db.execute('DELETE FROM cve WHERE year=?',(year,))
            def rows():
                for c,raw in records(packed,size,digest):
                    require(ID.fullmatch(c['id']),'Invalid CVE identifier')
                    yield c['id'],year,c.get('vulnStatus','Unknown'),zlib.compress(raw.encode(),1)
            db.executemany('INSERT INTO cve VALUES(?,?,?,?)',rows())
            db.execute('INSERT OR REPLACE INTO revisions VALUES(?,?,?)',(year,digest,date))
            print(year,digest,flush=True)
        total=db.execute('SELECT count(*) FROM cve').fetchone()[0]
        db.commit()
        return total
    finally:
        db.close()


def project(db,inventory,templates):
    """Never infer software from a MAC. Require an exact reported product and version."""
    assets=set()
    catalog=[]
    now=time.time()
    for r in templates:
        name,version=r['product'],r['version']
        require(all(re.fullmatch('[A-Za-z0-9_.+:~-]{1,128}',s) for s in (name,version)),'Invalid selector')
        require(ID.fullmatch(r['id']) and type(r['port']) is int and 0<r['port']<=65535,'Invalid template')
        require(type(r['severity']) is int and 0<=r['severity']<=10 and
                all(type(r[k]) is bool for k in ('exposed','exploited')),'Invalid features')
        record=db.execute('SELECT status FROM cve WHERE id=?',(r['id'],)).fetchone()
        require(record and record[0].lower()!='rejected','Unknown or rejected CVE')
        token=hashlib.sha256((name+'@'+version).encode()).hexdigest()[:32]
        hosts={str(ipaddress.IPv4Address(a['host'])) for a in inventory
               if 0<=now-a['observed']<86400 and any(p['product']==name and p['version']==version for p in a['software'])}
        if hosts:
            assets.update((h,token) for h in hosts)
            catalog.append(dict(id=r['id'].lower()+'-'+token[:8],product=token,
                                **{k:r[k] for k in ('port','severity','exposed','exploited')}))
    require(len(assets)<=64 and len(catalog)<=64 and len({c['id'] for c in catalog})==len(catalog),'Split or deduplicate projection')
    return dict(assets=[dict(host=h,product=t) for h,t in sorted(assets)],catalog=catalog)


def collect(host):
    """Collect locally installed Debian software. The caller supplies the managed LAN identity."""
    import subprocess
    result=subprocess.check_output(['/usr/bin/dpkg-query','-W','--showformat=$'+'{db:Status-Status}\t$'+'{Package}\t$'+'{Version}\n'],text=True)
    packages=[]
    for line in result.splitlines():
        status,name,version=line.split('\t')
        if status=='installed':
            packages.append(dict(product=name,version=version))
    require(packages,'No installed packages reported')
    return dict(host=str(ipaddress.IPv4Address(host)),observed=int(time.time()),software=packages)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('database',type=Path,nargs='?')
    parser.add_argument('--collect')
    parser.add_argument('--mirror',type=Path)
    parser.add_argument('--project',nargs=4,metavar=('INVENTORY','RULES','SIGNATURE','PUBLIC_KEY'),type=Path)
    args=parser.parse_args()
    if args.collect:
        print(json.dumps([collect(args.collect)]))
        return
    if not args.database:
        parser.error('Database path required')
    if not args.project:
        print('CVE records',sync(args.database,range(2002,datetime.date.today().year+1),args.mirror))
        return
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    inventory,rules,sig,pub=args.project
    public=load_pem_public_key(pub.read_bytes())
    require(isinstance(public,Ed25519PublicKey),'Expected Ed25519 feed authority')
    raw=rules.read_bytes()
    public.verify(sig.read_bytes(),raw)
    feed=json.loads(raw)
    require(feed['issued']<=time.time()<feed['expires']<=feed['issued']+604800,'Invalid feed lifetime')
    with sqlite3.connect(args.database) as db:
        print(json.dumps(project(db,json.loads(inventory.read_bytes()),feed['templates'])))


if __name__=='__main__':
    main()
