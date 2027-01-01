"""Offline vulnerability reference. Lookup never changes firewall policy."""
import json
import re
import sqlite3
import zlib
from pathlib import Path

DB=Path('/data/catalog/threat.db')
META=Path('/data/catalog/threat.json')
CVE=re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
def status():
    try:
        with META.open('rb') as source:
            raw=source.read(16385)
        if len(raw)>16384:
            raise ValueError('Oversized catalog metadata')
        meta=json.loads(raw)
        if not isinstance(meta,dict):
            raise ValueError('Invalid catalog metadata')
    except (OSError,ValueError,RecursionError):
        meta={}
    installed=False
    if DB.is_file():
        try:
            with sqlite3.connect(DB.resolve().as_uri()+'?mode=ro&immutable=1',uri=True,timeout=.5) as conn:
                names={row[0] for row in conn.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('cve','kev')")}
                installed=names=={'cve','kev'}
        except (OSError,sqlite3.Error):
            pass
    def source(name,category,count_key,date_key,hash_key):
        count=meta.get(count_key)
        if type(count) is not int or count<0:count=None
        published=meta.get(date_key)
        if not isinstance(published,str) or len(published)>50:published=None
        digest=meta.get(hash_key)
        if not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest):digest=None
        available=installed and count is not None and published is not None and digest is not None
        return dict(name=name,category=category,mode='offline snapshot',
                    state='Installed' if available else 'Unavailable',
                    count=count if available else None,published=published if available else None,
                    sha256=digest if available else None,lastSync=None)
    sources=[source('NVD','Vulnerabilities','nvdCount','nvdModified','nvdSHA256'),
             source('CISA KEV','Known exploitation','kevCount','kevReleased','kevSHA256')]
    # The upstream publication timestamp is not a successful appliance sync.
    # Keep legacy counts, while distinguishing missing snapshot files from empty catalogs.
    result={k:meta[k] for k in ('nvdYear','nvdCount','nvdModified','kevCount','kevReleased') if k in meta} if all(s['state']=='Installed' for s in sources) else {}
    return dict(result,state='Installed' if all(s['state']=='Installed' for s in sources) else 'Unavailable',sources=sources,automaticSync=False)

def lookup(value,db=DB):
    if not isinstance(value,str) or not CVE.fullmatch(value):
        raise ValueError('Enter an exact CVE ID, e.g. CVE-2026-12345')
    if not db.is_file():
        raise ValueError('Offline catalog not installed')
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as conn:
        cve=conn.execute('SELECT status,record FROM cve WHERE id=?',(value,)).fetchone()
        kev=conn.execute('SELECT record FROM kev WHERE id=?',(value,)).fetchone()
    result={'id':value,'found':bool(cve or kev),'knownExploited':bool(kev)}
    if cve:
        d=zlib.decompressobj()
        data=d.decompress(cve[1],32*1024*1024+1)
        if not d.eof or len(data)>32*1024*1024:raise ValueError('Invalid snapshot record')
        item=json.loads(data)
        desc=next((x.get('value','') for x in item.get('descriptions',[]) if x.get('lang')=='en'),'')
        scores=[]
        for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
            for m in item.get('metrics',{}).get(key,[])[:3]:
                score=m.get('cvssData',{}).get('baseScore')
                if isinstance(score,(int,float)) and 0<=score<=10:scores.append(score)
        result.update(status=cve[0],description=desc[:1800],scores=scores[:6],
            published=item.get('published','')[:32],modified=item.get('lastModified','')[:32])
    if kev:
        item=json.loads(kev[0])
        result['kev']={k:str(item.get(k,''))[:400] for k in ('vendorProject','product','vulnerabilityName','dateAdded','requiredAction','dueDate')}
    return result

