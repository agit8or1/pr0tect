"""Import licensed, locally extracted MaxMind Country CSV files for offline lookup.

This is reference-only tooling for a management workstation. No provider key,
download or redistribution; no automatic blocking. Physical location is an estimate.
"""
import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time

MAX_BYTES=256*1024*1024
MAX_NETWORKS=4_000_000
MAX_LOCATIONS=100_000

def require(ok,message):
    if not ok: raise ValueError(message)

def records(path,fields,limit,hashes):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX_BYTES,'Invalid CSV file size/type')
        digest=hashlib.file_digest(f,'sha256').hexdigest()
        f.seek(0)
        import io
        wrapper=io.TextIOWrapper(f,encoding='utf-8',newline='')
        try:
            csv.field_size_limit(4096)
            reader=csv.DictReader(wrapper)
            require(reader.fieldnames and len(reader.fieldnames)==len(set(reader.fieldnames))
                    and set(fields)<=set(reader.fieldnames),'Missing or duplicate CSV columns')
            count=0
            for row in reader:
                count+=1
                require(count<=limit and None not in row and all(v is not None for v in row.values()),'Invalid CSV row/count')
                yield row
            require(count>0,'Empty CSV')
        finally:
            wrapper.detach()
        f.seek(0)
        require(hashlib.file_digest(f,'sha256').hexdigest()==digest,'CSV changed during import')
        hashes[path.name]=digest

def import_db(dbpath,source,edition,published):
    require(edition in ('GeoLite2-Country','GeoIP2-Country'),'Select the licensed Country edition')
    date=dt.date.fromisoformat(published)
    require(dt.date(2000,1,1)<=date<=dt.datetime.now(dt.timezone.utc).date(),'Invalid source release date')
    old=None
    if dbpath.exists():
        require(dbpath.is_file() and not dbpath.is_symlink(),'Expected regular cache database')
        old=status(dbpath)
        require(old['edition']==edition and date>=dt.date.fromisoformat(old['published']),'GeoIP source or release regressed')
    fd,name=tempfile.mkstemp(prefix='.geoip-',dir=dbpath.parent)
    os.close(fd)
    temp=Path(name)
    hashes={}
    try:
        with sqlite3.connect(temp) as db:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('CREATE TABLE ranges (family INTEGER NOT NULL, start BLOB NOT NULL, end BLOB NOT NULL, located TEXT, registered TEXT, PRIMARY KEY(family,start)) WITHOUT ROWID')
            db.execute('CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            locations={}
            for row in records(source/(edition+'-Locations-en.csv'),('geoname_id','country_iso_code'),MAX_LOCATIONS,hashes):
                id=row['geoname_id']
                iso=row['country_iso_code']
                require(re.fullmatch('[0-9]{1,12}',id) and id not in locations
                        and (not iso or re.fullmatch('[A-Z]{2}',iso)),'Invalid location id or country code')
                locations[id]=iso or None
            counts={}
            for family in (4,6):
                def ranges():
                    for row in records(source/(edition+f'-Blocks-IPv{family}.csv'),
                            ('network','geoname_id','registered_country_geoname_id'),MAX_NETWORKS,hashes):
                        net=ipaddress.ip_network(row['network'],strict=True)
                        require(net.version==family,'Incorrect IP family')
                        def code(field):
                            id=row[field]
                            require(not id or id in locations,'Unknown location ID')
                            return locations.get(id)
                        yield family,int(net.network_address).to_bytes(16,'big'),int(net.broadcast_address).to_bytes(16,'big'),code('geoname_id'),code('registered_country_geoname_id')
                db.executemany('INSERT INTO ranges VALUES (?,?,?,?,?)',ranges())
                counts[str(family)]=db.execute('SELECT count(*) FROM ranges WHERE family=?',(family,)).fetchone()[0]
                require(counts[str(family)]>0,'Missing family')
            overlap=db.execute('SELECT 1 FROM (SELECT start, lag(end) OVER (PARTITION BY family ORDER BY start) AS prior FROM ranges) WHERE prior>=start LIMIT 1').fetchone()
            require(not overlap,'Overlapping GeoIP ranges')
            if old and old['published']==published:
                require(hashes==old['sha256'],'Conflicting GeoIP release date')
            metadata=dict(edition=edition,published=published,imported=int(time.time()),counts=counts,sha256=hashes)
            db.executemany('INSERT INTO metadata VALUES (?,?)',[(k,json.dumps(v)) for k,v in metadata.items()])
            db.commit()
        with temp.open('rb') as f:os.fsync(f.fileno())
        os.replace(temp,dbpath)
        fd=os.open(dbpath.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        return metadata
    finally:
        temp.unlink(missing_ok=True)
        temp.with_name(temp.name+'-journal').unlink(missing_ok=True)

def open_ro(path):
    require(path.is_file() and not path.is_symlink(),'GeoIP database unavailable')
    return sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)

def status(path):
    with open_ro(path) as db:
        return {k:json.loads(v) for k,v in db.execute('SELECT key,value FROM metadata')}

def lookup(path,value):
    address=ipaddress.ip_address(value)
    result=dict(address=str(address),located=None,registered=None,state='Unknown')
    if not address.is_global or address.is_multicast or address.is_reserved:
        return result
    needle=int(address).to_bytes(16,'big')
    with open_ro(path) as db:
        row=db.execute('SELECT end,located,registered FROM ranges WHERE family=? AND start<=? ORDER BY start DESC LIMIT 1',(address.version,needle)).fetchone()
        if row and needle<=row[0]:
            result.update(located=row[1],registered=row[2],state='Located' if row[1] else 'Unknown')
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True,type=Path)
    sub=parser.add_subparsers(dest='command',required=True)
    imp=sub.add_parser('import')
    imp.add_argument('--extracted',required=True,type=Path)
    imp.add_argument('--edition',required=True,choices=('GeoLite2-Country','GeoIP2-Country'))
    imp.add_argument('--published',required=True)
    imp.add_argument('--licensed-input',action='store_true',required=True)
    sub.add_parser('status')
    check=sub.add_parser('lookup');check.add_argument('address')
    args=parser.parse_args()
    if args.command=='import':
        result=import_db(args.db,args.extracted,args.edition,args.published)
    elif args.command=='status':result=status(args.db)
    else:result=lookup(args.db,args.address)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
