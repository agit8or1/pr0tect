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
        return json.loads(META.read_text())
    except (OSError,ValueError):
        return {'state':'Not installed'}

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
