"""Opt-in public feed collector for a trusted management workstation.

Read-only intelligence. Never modifies appliance firewall/IDS configuration.
Run sync periodically from a scheduler; individual sources have independent
refresh intervals, bounded payloads, durable last-good records and retry times.
"""
import argparse
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import time
import urllib.error
import urllib.request

MIB = 1024 * 1024
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
UTC = dt.timezone.utc
# Fixed HTTPS addresses: no user-supplied destinations, proxy or redirects.
# Source IDs are stable filename components, not UI labels.
SOURCES = {
    'kev': ('CISA KEV', 'Known exploitation',
            'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json', 8*MIB, 3600, 7*86400),
    'drop4': ('Spamhaus DROP IPv4', 'Malicious networks',
              'https://www.spamhaus.org/drop/drop_v4.json', 4*MIB, 3600, 93600),
    'drop6': ('Spamhaus DROP IPv6', 'Malicious networks',
              'https://www.spamhaus.org/drop/drop_v6.json', 4*MIB, 3600, 93600),
    'tor': ('Tor exit addresses', 'Anonymity network',
            'https://check.torproject.org/torbulkexitlist', MIB, 900, 3600),
    'feodo': ('Feodo Tracker recommended', 'Botnet C2',
              'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', MIB, 900, 3600),
}
def require(ok, message):
    if not ok:
        raise ValueError(message)

def stamp(value):
    require(isinstance(value,str) and len(value)<=40, 'Invalid publication date')
    when = dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    require(when.tzinfo is not None, 'Publication time must be timezone-aware')
    return int(when.timestamp())

def checked_time(value, now):
    require(type(value) is int and 0<value<=now+300, 'Invalid or future publication time')
    return value

def public_net(value, family):
    require(isinstance(value,str) and len(value)<=64, 'Invalid network')
    net=ipaddress.ip_network(value,strict=True)
    require(net.version==family and net.prefixlen >= (8 if family==4 else 16)
            and net.network_address.is_global and net.broadcast_address.is_global
            and not (net.network_address.is_multicast or net.broadcast_address.is_multicast
                     or net.network_address.is_reserved or net.broadcast_address.is_reserved),
            'Nonpublic, excessively broad or wrong-family network')
    return str(net)

def unique_json(pairs):
    out={}
    for key,value in pairs:
        require(key not in out,'Duplicate JSON field')
        out[key]=value
    return out

def loads(raw):
    return json.loads(raw,object_pairs_hook=unique_json,
                      parse_constant=lambda _:require(False,'Invalid JSON number'))

def parse(source, raw, now):
    require(source in SOURCES and 0<len(raw)<=SOURCES[source][3], 'Empty or oversized feed')
    text=raw.decode('utf-8','strict')
    if source=='kev':
        doc=loads(text)
        require(type(doc) is dict and type(doc.get('count')) is int
                and isinstance(doc.get('vulnerabilities'),list), 'Invalid KEV catalog')
        rows=doc['vulnerabilities']
        require(1<=len(rows)==doc['count']<=25000, 'Incomplete KEV catalog')
        published=checked_time(stamp(doc['dateReleased']),now)
        records={}
        for row in rows:
            require(type(row) is dict and isinstance(row.get('cveID'),str)
                    and CVE.fullmatch(row['cveID']) and row['cveID'] not in records, 'Invalid or duplicate CVE ID')
            record={}
            for key in ('vendorProject','product','vulnerabilityName','dateAdded','requiredAction','dueDate'):
                value=row.get(key)
                require(isinstance(value,str) and 0<len(value)<=4000, 'Invalid KEV record')
                record[key]=value
            for key in ('dateAdded','dueDate'):
                dt.date.fromisoformat(record[key])
            records[row['cveID']]=record
        return published,records,{}
    if source in ('drop4','drop6'):
        lines=text.splitlines()
        require(2<=len(lines)<=50001,'Invalid DROP document length')
        meta=loads(lines[-1])
        require(type(meta) is dict and 'cidr' not in meta and isinstance(meta.get('copyright'),str),
                'Missing DROP terminal metadata')
        published=checked_time(meta.get('timestamp'),now)
        records={}
        for line in lines[:-1]:
            row=loads(line)
            require(type(row) is dict and row.get('type') is None and isinstance(row.get('sblid'),str)
                    and re.fullmatch(r'SBL[0-9]{1,12}',row['sblid']), 'Invalid DROP record')
            net=public_net(row.get('cidr'),4 if source=='drop4' else 6)
            # The live provider can list one prefix with several SBL references.
            # Preserve every unique reference and expose the raw vs unique count.
            records.setdefault(net,set()).add(row['sblid'])
        return published,{net:sorted(ids) for net,ids in records.items()}, {
            'copyright':meta['copyright'][:1000],'sourceRows':len(lines)-1}
    lines=text.splitlines()
    if source=='tor':
        require(10<=len(lines)<=50000,'Unexpected Tor list size')
        records={}
        for line in lines:
            require(line and '/' not in line,'Tor expects individual addresses')
            address=ipaddress.ip_address(line)
            net=public_net(line,address.version)
            records[net]='Tor exit address (not a malicious verdict)'
        # This endpoint has no embedded publication time or count.
        return None,records,{'sourceRows':len(lines),'publicationKnown':False}
    require(3<=len(lines)<=50020 and 'Feodo Tracker Botnet C2 IP Blocklist (recommended)' in text[:1024],
            'Invalid Feodo header')
    header=re.search(r'(?m)^# Last updated: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC\s*#?\s*$',text[:1024])
    footer=re.fullmatch(r'# END (\d{1,5}) entries',lines[-1])
    require(header is not None and footer is not None,'Missing Feodo timestamp or terminal count')
    published=checked_time(stamp(header[1].replace(' ','T')+'Z'),now)
    records={}
    for line in lines[:-1]:
        if not line or line.startswith('#'):continue
        require('/' not in line,'Feodo expects individual IP addresses')
        net=public_net(line,4)
        require(net not in records,'Duplicate Feodo address')
        records[net]='Botnet C2'
    require(len(records)==int(footer[1]), 'Incomplete Feodo document')
    return published,records,{}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('Unexpected provider redirect')

def fetch(source):
    _,_,url,limit,_,_=SOURCES[source]
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request=urllib.request.Request(url,headers={'User-Agent':'pr0tect-intelligence-collector/1','Accept-Encoding':'identity'})
    deadline=time.monotonic()+60
    with opener.open(request,timeout=15) as response:
        require(response.geturl()==url and response.status==200,'Unexpected provider response')
        require(response.headers.get('Content-Encoding','identity').lower()=='identity','Unexpected encoding')
        length=response.headers.get('Content-Length')
        if length is not None:
            require(0<int(length)<=limit,'Invalid response length')
        raw=bytearray()
        while True:
            require(time.monotonic()<deadline,'Provider response deadline exceeded')
            chunk=response.read1(min(65536,limit+1-len(raw)))
            if not chunk: break
            raw.extend(chunk)
            require(len(raw)<=limit,'Oversize feed')
        if length is not None: require(len(raw)==int(length),'Incomplete response')
        return bytes(raw)

def read(path,limit=24*MIB):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,'rb') as handle:
        require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode),'Invalid cache file')
        raw=handle.read(limit+1)
    require(len(raw)<=limit,'Oversize cache')
    return loads(raw)

def write(path,record):
    raw=json.dumps(record,ensure_ascii=True,allow_nan=False,separators=(',',':'),sort_keys=True).encode()
    require(len(raw)<=24*MIB,'Cache exceeds quota')
    fd,name=tempfile.mkstemp(prefix='.intel-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        Path(name).unlink(missing_ok=True)

def sync(root,source,now,download=fetch,force=False):
    path=root/(source+'.json')
    attempt=root/(source+'.attempt.json')
    old=read(path)
    last=read(attempt,8192) or {}
    interval=SOURCES[source][4]
    # A failed source retries independently, no aggressive retries or loop.
    if not force and 0<=now-last.get('at',0)<(min(300,interval) if last.get('error') else interval):
        return
    try:
        raw=download(source)
        published,records,metadata=parse(source,raw,now)
        digest=hashlib.sha256(raw).hexdigest()
        if old and published is not None and old['published'] is not None:
            require(published>=old['published'],'Provider snapshot regressed')
            require(published!=old['published'] or records==old['records'],'Conflicting publication timestamp')
        write(path,dict(source=source,published=published,checked=now,digest=digest,
                        records=records,metadata=metadata))
        write(attempt,dict(at=now,error=None))
    except (OSError,ValueError,TypeError,KeyError,RecursionError,urllib.error.URLError) as error:
        # Retain the previous snapshot byte-for-byte. Never turn failure into zero indicators.
        write(attempt,dict(at=now,error=type(error).__name__+': '+str(error)[:150]))

def status(root,now):
    rows=[]
    for source,(name,category,url,_,interval,max_age) in SOURCES.items():
        snapshot=read(root/(source+'.json'))
        last=read(root/(source+'.attempt.json'),8192) or {}
        published=snapshot['published'] if snapshot else None
        checked=snapshot['checked'] if snapshot else None
        stale=snapshot is not None and ((published is not None and now-published>max_age) or now-checked>2*interval)
        state='Unavailable' if not snapshot else 'Stale' if stale else 'Publication unknown' if published is None else 'Available'
        if last.get('error'): state='Failed; last good '+state.lower() if snapshot else 'Failed'
        rows.append(dict(id=source,name=name,category=category,url=url,state=state,
            count=len(snapshot['records']) if snapshot else None,published=published,lastSync=checked,
            lastAttempt=last.get('at'),lastError=last.get('error'),sha256=snapshot['digest'] if snapshot else None,
            nextSync=last['at']+(min(300,interval) if last.get('error') else interval) if last else None,
            sourceRows=snapshot['metadata'].get('sourceRows') if snapshot else None,
            mode='reference only'))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--source',action='append',choices=tuple(SOURCES))
    parser.add_argument('command',choices=('sync','status'))
    args=parser.parse_args()
    if args.command=='sync' and not args.source:
        parser.error('Explicit --source selection is required; review source terms before enabling')
    args.cache.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=args.cache.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid() and not info.st_mode&0o077,
            'Use a private, owner-only cache directory')
    fd=os.open(args.cache/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.command=='sync':
            for source in dict.fromkeys(args.source):
                sync(args.cache,source,int(time.time()))
        rows=status(args.cache,int(time.time()))
        print(json.dumps(rows,indent=2))
        if args.command=='sync' and any(r['lastError'] for r in rows if r['id'] in args.source):
            raise SystemExit(1)
if __name__=='__main__':
    main()
