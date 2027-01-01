"""Offline vulnerability reference. Lookup never changes firewall policy."""
import json
import os
import stat
import tempfile
import time
import re
import sqlite3
import zlib
from pathlib import Path

DB=Path('/data/catalog/threat.db')
META=Path('/data/catalog/threat.json')
CVE=re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
# A workstation report is operator-supplied telemetry, not trusted policy or
# an appliance sync. Only these fixed public sources can be represented.
REPORT=Path('/data/intel-report.json')
REPORT_SOURCES={
    'kev':('CISA KEV (workstation)','Known exploitation',25000,3600,7*86400),
    'drop4':('Spamhaus DROP IPv4','Malicious IP',50000,3600,93600),
    'drop6':('Spamhaus DROP IPv6','Malicious IP',50000,3600,93600),
    'feodo':('Feodo Tracker recommended','Malicious IP',50000,900,3600),
    'tor':('Tor exit addresses','Anonymity networks',50000,900,3600),
}

def validate_report(rows,now):
    if not isinstance(rows,list) or len(rows)!=len(REPORT_SOURCES):
        raise ValueError('Choose a complete report from the pr0tect workstation collector')
    cleaned={}
    for row in rows:
        if not isinstance(row,dict) or len(row)>20 or not isinstance(row.get('id'),str):
            raise ValueError('Invalid source report row')
        key=row['id']
        if key not in REPORT_SOURCES or key in cleaned:
            raise ValueError('Unknown or duplicate report source')
        count,digest,publication,checked,attempt,error=(row.get(k) for k in (
            'count','sha256','published','lastSync','lastAttempt','lastError'))
        def timestamp(x):
            if x is not None and (type(x) is not int or not 0<x<=now+300):
                raise ValueError('Invalid or future report timestamp')
            return x
        publication,checked,attempt=map(timestamp,(publication,checked,attempt))
        if error is not None and (not isinstance(error,str) or not 1<=len(error)<=250):
            raise ValueError('Invalid report error')
        if checked is None:
            if any(v is not None for v in (count,digest,publication)):
                raise ValueError('Unsynced source cannot claim records')
        elif (type(count) is not int or not 0<=count<=REPORT_SOURCES[key][2] or
              not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest) or
              (key!='tor' and publication is None) or (key=='tor' and publication is not None) or
              (publication is not None and publication>checked+300) or
              attempt is None or attempt<checked):
            raise ValueError('Invalid successful source synchronization metadata')
        if error is not None and attempt is None:
            raise ValueError('Missing failed attempt timestamp')
        # The workstation's error text may contain user content. Never persist
        # or display it. Do not trust reported category, URL, name or state.
        cleaned[key]=dict(id=key,count=count,sha256=digest,published=publication,
                           lastSync=checked,lastAttempt=attempt,lastError='Sync failed on workstation' if error else None)
    return [cleaned[key] for key in REPORT_SOURCES]

def saved_report(now):
    try:
        fd=os.open(REPORT,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                return None
            raw=source.read(16385)
        if len(raw)>16384:return None
        data=json.loads(raw)
        if not isinstance(data,dict) or type(data.get('imported')) is not int or not 0<data['imported']<=now+300:
            return None
        return dict(imported=data['imported'],rows=validate_report(data['rows'],now))
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        return None

def import_report(rows,now=None):
    now=int(time.time()) if now is None else now
    if not os.path.ismount(REPORT.parent):
        raise ValueError('Persistent data partition is unavailable')
    clean=validate_report(rows,now)
    old=saved_report(now)
    if old:
        for before,after in zip(old['rows'],clean):
            for field in ('published','lastSync','lastAttempt'):
                if before[field] is not None and (after[field] is None or after[field]<before[field]):
                    raise ValueError('Workstation report regressed; preserve last known data')
            if before['lastSync'] is not None and before['lastSync']==after['lastSync'] and (
                    before['count']!=after['count'] or before['sha256']!=after['sha256']):
                raise ValueError('Conflicting report for the same successful sync')
    raw=json.dumps(dict(imported=now,rows=clean),ensure_ascii=True,allow_nan=False).encode()
    fd,name=tempfile.mkstemp(prefix='.intel-report-',dir=REPORT.parent)
    try:
        with os.fdopen(fd,'wb') as output:
            output.write(raw);output.flush();os.fsync(output.fileno())
        os.replace(name,REPORT)
        fd=os.open(REPORT.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:Path(name).unlink(missing_ok=True)

def workstation_sources():
    now=int(time.time())
    report=saved_report(now)
    if not report:return dict(imported=None,sources=[])
    rows=[]
    for row in report['rows']:
        key=row['id'];name,category,_,interval,max_age=REPORT_SOURCES[key]
        checked=row['lastSync'];published=row['published']
        stale=checked is not None and (now-checked>2*interval or published is not None and now-published>max_age)
        state='Not synced' if checked is None else 'Stale' if stale else 'Publication unknown' if published is None else 'Reported available'
        if row['lastError']:state='Failed · last good retained' if checked is not None else 'Sync failed'
        rows.append(dict(row,name=name,category=category,mode='workstation report',state=state,stale=stale))
    return dict(imported=report['imported'],sources=rows)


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
    return dict(result,state='Installed' if all(s['state']=='Installed' for s in sources) else 'Unavailable',sources=sources,automaticSync=False,workstation=workstation_sources())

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

