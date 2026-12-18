"""Fixed public sources. Normalize data without interpreting advisory text as policy."""
from contextlib import closing, contextmanager
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time
from urllib.request import Request, HTTPRedirectHandler, build_opener
from urllib.parse import urlsplit
import zipfile

from .advisories import _kev
from .profile import Invalid

CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')
SOURCES = {
    'cve':'https://github.com/CVEProject/cvelistV5.git',
    'ghsa':'https://github.com/github/advisory-database.git',
    'nvd':'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-',
    'kev':'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    'epss':'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
    'attack':'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
    'osv':'https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip',
    'vendor':'https://security-tracker.debian.org/tracker/data/json',
    'drop':'https://www.spamhaus.org/drop/drop_v4.json',
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS records(
 source TEXT, id TEXT, title TEXT, updated TEXT, score REAL, data TEXT, PRIMARY KEY(source,id));
CREATE TABLE IF NOT EXISTS publication(source TEXT,id TEXT,day TEXT,PRIMARY KEY(source,id));
CREATE INDEX IF NOT EXISTS publication_date ON publication(day);
CREATE TABLE IF NOT EXISTS dated_sources(source TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS revisions(source TEXT,id TEXT,at INTEGER,data TEXT);
CREATE INDEX IF NOT EXISTS prior ON revisions(source,id,at);
CREATE TABLE IF NOT EXISTS sync(source TEXT PRIMARY KEY,at INTEGER,count INTEGER,digest TEXT,revision TEXT);
CREATE TABLE IF NOT EXISTS parts(source TEXT, part TEXT, digest TEXT, PRIMARY KEY(source,part));
CREATE TABLE IF NOT EXISTS products(product TEXT,source TEXT,id TEXT,vendor TEXT,detail TEXT);
CREATE INDEX IF NOT EXISTS product_name ON products(product);
CREATE INDEX IF NOT EXISTS product_ids ON products(source,id);
CREATE VIRTUAL TABLE IF NOT EXISTS lookup USING fts5(source UNINDEXED,id,title,tokenize='unicode61');
CREATE TABLE IF NOT EXISTS aliases(source TEXT,id TEXT,cve TEXT);
CREATE INDEX IF NOT EXISTS alias_ids ON aliases(source,id);
CREATE INDEX IF NOT EXISTS alias_cve ON aliases(cve);
CREATE TABLE IF NOT EXISTS kev_events(
 seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS kev_recent ON kev_events(at);
PRAGMA user_version=2;
"""


def require(ok, msg='Invalid source record'):
    if not ok:
        raise Invalid(msg)


@contextmanager
def connect(path):
    with closing(sqlite3.connect(path, timeout=300)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA trusted_schema=OFF')
        with db:
            yield db


def init(folder):
    folder.mkdir(exist_ok=True,parents=True,mode=0o700)
    with connect(folder/'feeds.sqlite') as db:
        require(db.execute('pragma user_version').fetchone()[0]<=2,'Newer database requires a newer gateway.')
        db.execute('pragma journal_mode=WAL')
        db.executescript(SCHEMA)


class FeedRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        dest=urlsplit(newurl)
        require(dest.scheme=='https' and dest.netloc==urlsplit(req.full_url).netloc,
                'Refusing a feed redirect to a different origin.')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url, path, maximum=160*1024**2, progress=None):
    digest = hashlib.sha256()
    require(url in SOURCES.values() or re.fullmatch(re.escape(SOURCES['nvd'])+r'(?:[0-9]{4}|modified)\.(?:json\.gz|meta)',url),
            'Unapproved source URL.')
    with build_opener(FeedRedirect()).open(Request(url,headers={'User-Agent':'pr0tect feed sync'}),timeout=60) as r, path.open('wb') as out:
        require(r.url.startswith('https://') and r.status==200,'HTTPS feed unavailable')
        while block:=r.read(262144):
            require(out.tell()+len(block)<=maximum,'Feed exceeds size limit')
            digest.update(block)
            out.write(block)
            if progress and out.tell()%(4*1024**2)==0:
                progress(f'Downloaded {out.tell()//1024**2:,} MiB')
        require(out.tell() and int(r.headers.get('Content-Length',out.tell()))==out.tell(),'Incomplete feed')
    return digest.hexdigest()


def nvd_file(part, folder):
    url=SOURCES['nvd']+part
    meta=folder/(part+'.meta')
    fetch(url+'.meta',meta,8192)
    info=dict(line.split(':',1) for line in meta.read_text().splitlines() if ':' in line)
    expected=info['sha256'].strip().lower()
    size=int(info['size'])
    require(0<size<=2*1024**3 and re.fullmatch('[a-f0-9]{64}',expected))
    path=folder/(part+'.gz')
    digest=hashlib.sha256()
    try:
        if not path.exists():
            fetch(url+'.json.gz',path)
        with gzip.open(path) as stream:
            while chunk:=stream.read(262144):
                size-=len(chunk)
                require(size>=0)
                digest.update(chunk)
        require(size==0 and digest.hexdigest()==expected,'NVD checksum mismatch for '+part)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path,expected

def normalize(data, nvd=False):
    if nvd:
        key,stamp=data['id'],data['lastModified']
        main=data
        metrics=[v.get('cvssData',{}) for name in main.get('metrics',{}) if name.startswith('cvss')
                 for v in main['metrics'][name]]
        cwe=[d['value'] for entry in main.get('weaknesses',[]) for d in entry['description']]
        affected=[]
        status=main.get('vulnStatus')
    else:
        meta=data['cveMetadata']
        require(data['dataVersion'].startswith('5.'))
        key,stamp=meta['cveId'],meta.get('dateUpdated','')
        main=data['containers']['cna']
        metrics=[v for entry in [main,*data['containers'].get('adp',[])] for m in entry.get('metrics',[])
                 for k,v in m.items() if k.lower().startswith('cvss')]
        cwe=[d.get('cweId','') for entry in main.get('problemTypes',[]) for d in entry['descriptions']]
        affected=main.get('affected',[])
        status=meta['state']
    require(CVE.fullmatch(key))
    desc=main.get('descriptions',[])
    title=next((d['value'] for d in desc if d['lang'].lower().startswith('en')),main.get('title') or status or key)
    scores=[dict(score=m['baseScore'],vector=m.get('vectorString')) for m in metrics if 'baseScore' in m]
    return key,title[:4096],stamp,max((float(m['score']) for m in scores),default=None),dict(
        published=main.get("published") if nvd else meta.get("datePublished"),status=status,affected=affected,scores=scores,cwe=sorted({k for k in cwe if k.startswith('CWE-')}),
        references=[v['url'] for v in main.get('references',[])][:12])


def github_record(data):
    require(re.fullmatch(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}',data['id']))
    affected=[]
    if not data.get('withdrawn'):
        for a in data.get('affected',[]):
            package=a.get('package')
            if package:
                affected.append(dict(product=package['name'],vendor=package['ecosystem'],
                    versions=a.get('versions',[]),ranges=a.get('ranges',[])))
    extra=data.get('database_specific',{})
    return data['id'],data.get('summary') or data['id'],data['modified'],None,dict(
        affected=affected,aliases=data.get('aliases',[]),references=data.get('references',[])[:16],
        published=data.get('published'),withdrawn=data.get('withdrawn'),vectors=data.get('severity',[]),
        severity=extra.get('severity'),cwe=extra.get('cwe_ids',[]))


def git_cves(folder, previous, source='cve'):
    require(source in ('cve','ghsa'))
    github=source=='ghsa'
    root='advisories/github-reviewed' if github else 'cves'
    pattern=re.compile(rb'GHSA-[a-z0-9-]+\.json' if github else rb'CVE-\d{4}-\d{4,}\.json')
    repo=folder/(source+'.git')
    def run(*args):
        return subprocess.check_output(['git','--git-dir='+str(repo),*args],timeout=1200,stderr=subprocess.DEVNULL)
    if not repo.exists():
        run('init','--bare','-q')
    run('-c','http.followRedirects=false','fetch','--depth=1','--quiet','--no-tags',SOURCES[source],'refs/heads/main')
    tip=run('rev-parse','FETCH_HEAD').decode().strip()
    run('update-ref','refs/heads/main',tip)
    if previous and previous==tip:
        return tip,True,iter(())
    delta=bool(previous)
    if previous:
        try:
            changes={f for f in run('diff','--name-only',previous,tip,'--',root).splitlines()
                     if pattern.fullmatch(f.split(b'/')[-1])}
        except subprocess.SubprocessError:
            delta=False
    files={}
    for line in run('ls-tree','-r',tip,'--',root).splitlines():
        mode,kind,oid,name=line.split(None,3)
        if name.endswith(b'.json') and pattern.fullmatch(name.split(b'/')[-1]):
            files[name]=oid
    require(len(files)>(1000 if github else 100000),'Incomplete advisory tree')
    if delta and changes-files.keys():
        delta=False
    def records():
        with subprocess.Popen(['git','--git-dir='+str(repo),'cat-file','--batch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
            for path,oid in files.items():
                if delta and path not in changes:
                    continue
                proc.stdin.write(oid+b'\n')
                proc.stdin.flush()
                obj,kind,size=proc.stdout.readline().split()
                require(kind==b'blob' and oid==obj and int(size)<8*1024**2)
                raw=proc.stdout.read(int(size))
                require(proc.stdout.read(1)==b'\n' and hashlib.sha1(b'blob '+size+b'\0'+raw).hexdigest().encode()==oid)
                item=(github_record if github else normalize)(json.loads(raw))
                require(path.endswith(item[0].encode()+b'.json'))
                yield item
    return tip,delta,records()


def store(folder,source,rows,digest,revision='',partial=False,part='',progress=lambda n:None):
    now=int(time.time())
    with connect(folder/'feeds.sqlite') as db:
        db.execute("CREATE TEMP TABLE incoming(id TEXT PRIMARY KEY,title TEXT,updated TEXT,score REAL,data TEXT)")
        db.execute("CREATE TEMP TABLE labels(product,source,id,vendor,detail)")
        db.execute("CREATE TEMP TABLE links(source,id,cve)")
        count=0
        for key,title,updated,score,data in rows:
            require(type(key) is str and 0<len(key)<=300 and type(title) is str)
            raw=json.dumps(data,sort_keys=True,separators=(',',':'))
            db.execute('INSERT INTO incoming VALUES(?,?,?,?,?)',(key,title[:4096],updated,score,raw))
            for a in data.get('affected',[]):
                name=a.get('product') or a.get('packageName') or ''
                if name.lower() not in ('','n/a','unknown','unspecified'):
                    db.execute('INSERT INTO labels VALUES(?,?,?,?,?)',(name.lower(),source,key,(a.get('vendor') or '').lower(),json.dumps(a)))
            for alias in data.get('aliases',[]):
                if CVE.fullmatch(alias):
                    db.execute('INSERT INTO links VALUES(?,?,?)',(source,key,alias))
            count+=1
            if count%10000==0:
                progress(count)
        progress(f'Comparing {count:,} incoming records')
        require(count or partial,'Empty feed refused')
        db.commit()
        db.execute('BEGIN IMMEDIATE')
        if digest and part:
            db.execute('INSERT OR REPLACE INTO parts VALUES(?,?,?)',(source,part,digest))
        if source=='drop':
            old=db.execute("SELECT max(CAST(updated AS INTEGER)) FROM records WHERE source='drop'").fetchone()[0]
            fresh=db.execute("SELECT min(CAST(updated AS INTEGER)) FROM incoming").fetchone()[0]
            require(fresh and (not old or fresh>=old),'Refusing older reputation data.')
        if source=='kev':
            # Catalog release dates change even when the individual advisories do not.
            db.execute('''UPDATE incoming AS i SET updated=r.updated FROM records AS r
                WHERE r.source='kev' AND i.id=r.id AND i.title=r.title AND i.data=r.data''')
        db.execute('CREATE TEMP TABLE changed(id TEXT PRIMARY KEY)')
        db.execute("""INSERT INTO changed SELECT i.id FROM incoming i LEFT JOIN records r ON r.source=? AND r.id=i.id
                      WHERE r.id IS NULL OR r.updated IS NOT i.updated OR r.title!=i.title OR r.data!=i.data OR r.score IS NOT i.score""",(source,))
        if not partial:
            db.execute('INSERT INTO changed SELECT id FROM records WHERE source=? AND id NOT IN (SELECT id FROM incoming)',(source,))
        if source=='kev' and db.execute("SELECT 1 FROM sync WHERE source='kev'").fetchone():
            db.execute("""INSERT INTO kev_events(at,id,kind,title)
                SELECT ?,c.id,CASE WHEN i.id IS NULL THEN 'removed' WHEN r.id IS NULL THEN 'added'
                    ELSE 'updated' END,substr(coalesce(i.title,r.title),1,240)
                FROM changed c LEFT JOIN incoming i ON c.id=i.id
                LEFT JOIN records r ON c.id=r.id AND r.source='kev' ORDER BY c.id""",(now,))
        db.execute("""INSERT INTO revisions SELECT source,id,?,json_object('title',title,'updated',updated,'score',score,'data',data)
                      FROM records WHERE source=? AND id IN (SELECT id FROM changed)""",(now,source))
        if source not in ('epss','drop'):
            db.execute('DELETE FROM lookup WHERE rowid IN (SELECT rowid FROM records WHERE source=? AND id IN (SELECT id FROM changed))',(source,))
        progress('Writing changes and rebuilding search indexes')
        for table in ('products','aliases','records'):
            db.execute('DELETE FROM '+table+' WHERE source=? AND id IN (SELECT id FROM changed)',(source,))
        db.execute('INSERT INTO records SELECT ?,i.* FROM incoming i JOIN changed USING(id)',(source,))
        db.execute('INSERT INTO products SELECT * FROM labels WHERE id IN (SELECT id FROM changed)')
        db.execute('INSERT INTO aliases SELECT * FROM links WHERE id IN (SELECT id FROM changed)')
        if source not in ('epss','drop'):
            db.execute('INSERT INTO lookup(rowid,source,id,title) SELECT rowid,source,id,title FROM records WHERE source=? AND id IN (SELECT id FROM changed)',(source,))
        if source in ('cve','kev'):
            db.execute('DELETE FROM publication WHERE source=? AND id IN (SELECT id FROM changed)',(source,))
            db.execute("""INSERT INTO publication
                SELECT ?,id,date(json_extract(data,'$.published')) FROM incoming
                WHERE id IN (SELECT id FROM changed) AND date(json_extract(data,'$.published')) IS NOT NULL
                AND coalesce(json_extract(data,'$.status'),'PUBLISHED')='PUBLISHED'""",(source,))
            if not partial:
                db.execute('INSERT OR IGNORE INTO dated_sources VALUES(?)',(source,))
        total=db.execute('SELECT COUNT(*) FROM records WHERE source=?',(source,)).fetchone()[0]
        db.execute('INSERT OR REPLACE INTO sync VALUES(?,?,?,?,?)',(source,int(time.time()),total,digest,revision))
        return total


def nvd_rows(path):
    with gzip.open(path,'rt',encoding='utf-8') as f:
        decoder=json.JSONDecoder()
        buf=f.read(65536)
        expected=int(re.search(r'"totalResults"\s*:\s*(\d+)',buf)[1])
        buf=buf[re.search(r'"vulnerabilities"\s*:\s*\[',buf).end():]
        for _ in range(expected):
            buf=buf.lstrip(', \t\r\n')
            while True:
                try:
                    doc,n=decoder.raw_decode(buf)
                    break
                except json.JSONDecodeError:
                    extra=f.read(65536)
                    require(extra and len(buf)<16*1024**2,'Incomplete NVD record')
                    buf=(buf+extra).lstrip(', \t\r\n')
            yield normalize(doc['cve'],True)
            buf=buf[n:]
        require(re.fullmatch(r'\s*\]\s*\}\s*',buf+f.read(1024)),'Incomplete NVD file')


def sync(folder,source,full=False,progress=lambda message:None):
    with connect(folder/'feeds.sqlite') as db:
        prior=db.execute('SELECT * FROM sync WHERE source=?',(source,)).fetchone()
        if source=='cve' and not db.execute("SELECT 1 FROM dated_sources WHERE source='cve'").fetchone():
            full=True
        done=dict(db.execute('SELECT part,digest FROM parts WHERE source=?',(source,)))
    if source=='ghsa':
        progress('Checking reviewed GitHub advisories')
        tip,delta,rows=git_cves(folder,prior['revision'] if prior and not full else '',source)
        return store(folder,source,rows,tip,tip,delta,progress=progress)
    if source=='cve':
        progress('Fetching the official CVE List and checking its file inventory')
        tip,delta,rows=git_cves(folder,prior['revision'] if prior and not full else '')
        progress('Reading changed CVEs' if delta else 'Reading all CVE years')
        return store(folder,source,rows,tip,tip,delta,progress=progress)
    if source=='nvd':
        years=[str(n) for n in range(2002,datetime.now(timezone.utc).year+1)]
        if prior and time.time()-prior['at']>7*86400:
            full=True
        for year in years+['modified']:
            if year in done and not full and year!='modified':
                continue
            progress('Downloading and verifying NVD '+year)
            path,digest=nvd_file(year,folder)
            count=store(folder,source,nvd_rows(path),digest,year,True,year,progress)
            path.unlink(missing_ok=True)
        return count
    with tempfile.TemporaryDirectory(dir=folder) as name:
        path=Path(name)/'data'
        progress('Downloading source')
        digest=fetch(SOURCES[source],path,progress=progress)
        progress('Validating and reading records')
        return store(folder,source,decode(source,path),digest,progress=progress)


def decode(source,path):
    if source=='epss':
        with gzip.open(path,'rt') as stream:
            line=stream.readline()
            stamp=re.search(r'score_date:([0-9-]+)',line)[1]
            for r in csv.DictReader(stream):
                require(CVE.fullmatch(r['cve']) and 0<=float(r['epss'])<=1 and 0<=float(r['percentile'])<=1)
                yield r['cve'],'FIRST EPSS',stamp,float(r['epss']),dict(percentile=float(r['percentile']))
    elif source=='kev':
        doc=json.loads(path.read_bytes())
        for entry in doc['vulnerabilities']:
            for key in ('vendorProject','product','vulnerabilityName'):
                entry[key]=' '.join(entry[key].split())
        for r,raw in zip(list(_kev(doc,datetime.now(timezone.utc))),doc['vulnerabilities']):
            yield r['id'],r['title'],r['modified'],None,dict(vendor=r['vendor'],product=r['product'],
                      published=r['added'],action=raw['requiredAction'],description=raw['shortDescription'],due=raw['dueDate'])
    elif source=='drop':
        from .network_feed import networks
        yield from networks(path)
    elif source=='attack':
        for obj in json.loads(path.read_bytes())['objects']:
            if obj['type']=='attack-pattern' and not obj.get('revoked') and not obj.get('x_mitre_deprecated'):
                key=next(v['external_id'] for v in obj['external_references'] if v.get('source_name')=='mitre-attack')
                yield key,obj['name'],obj['modified'],None,dict(description=obj['description'][:4096],
                    tactics=[v['phase_name'] for v in obj.get('kill_chain_phases',[])])
    elif source=='osv':
        with zipfile.ZipFile(path) as z:
            require(sum(f.file_size for f in z.infolist())<1024**3)
            for f in z.infolist():
                require(f.file_size<12*1024**2)
                r=json.loads(z.read(f))
                if r.get('withdrawn'):
                    continue
                affected=[dict(product=a['package']['name'],vendor=a['package']['ecosystem'],
                               versions=a.get('versions',[]),ranges=a.get('ranges',[]))
                          for a in r.get('affected',[]) if 'package' in a]
                yield r['id'],r.get('summary') or r.get('details') or r['id'],r['modified'],None,dict(
                    affected=affected,aliases=r.get('aliases',[]),references=r.get('references',[])[:8])
    elif source=='vendor':
        for package,items in json.loads(path.read_bytes()).items():
            for key,r in items.items():
                if CVE.fullmatch(key):
                    yield package+':'+key,r.get('description') or key,'',None,dict(aliases=[key],
                        affected=[dict(product=package,vendor='Debian',releases=r.get('releases',{}))])
    else:
        raise Invalid('Unknown source')


def inspect_db(folder):
    with connect(folder/'feeds.sqlite') as db:
        result={r['source']:dict(r) for r in db.execute('SELECT * FROM sync')}
        if 'nvd' in result:
            result['nvd']['years']=[r[0] for r in db.execute("SELECT part FROM parts WHERE source='nvd' AND part!='modified' ORDER BY part")]
        return result


def kev_window(folder):
    with connect(folder/'feeds.sqlite') as db:
        return [dict(x) for x in db.execute("SELECT * FROM kev_events WHERE at>=? ORDER BY seq DESC",
                                           (int(time.time())-604800,))]


def recent(folder):
    """Cache seven UTC calendar days without scanning descriptions on dashboard refresh."""
    with connect(folder/'feeds.sqlite') as db:
        result={r[0]:[] for r in db.execute('SELECT source FROM dated_sources')}
        for row in db.execute("""SELECT p.source,p.id,p.day,substr(r.title,1,180) AS title
                FROM publication p JOIN records r USING(source,id)
                WHERE p.day BETWEEN date('now','-6 days') AND date('now')
                ORDER BY p.day DESC,p.id"""):
            if row['source'] in result:
                result[row['source']].append(dict(row))
        return result


def search(folder,source,term='',offset=0,critical=False,exploited=False):
    require(source in SOURCES and type(term) is str and len(term)<=120 and type(offset) is int and 0<=offset<=1000000)
    query='SELECT r.source,r.id,r.title,r.score,r.updated FROM records r WHERE r.source=?'
    args=[source]
    term=term.strip()
    if term:
        if CVE.fullmatch(term.upper()):
            query+=' AND (r.id=? OR r.id IN (SELECT id FROM aliases WHERE source=? AND cve=?))'
            args.extend([term.upper(),source,term.upper()])
        elif source in ('epss','drop'):
            query+=' AND r.id GLOB ?'
            args.append(term.upper()+'*')
        else:
            terms=re.findall(r'\w+',term)
            require(terms,'Enter searchable text.')
            query+=' AND r.rowid IN (SELECT rowid FROM lookup WHERE lookup MATCH ? AND source=?)'
            args.extend([' AND '.join('"'+t+'"*' for t in terms),source])
    if critical:
        query+=' AND r.score>=9'
    if exploited:
        query+=" AND r.id IN (SELECT id FROM records WHERE source='kev')"
    with connect(folder/'feeds.sqlite') as db:
        return [dict(r) for r in db.execute(query+' ORDER BY r.id LIMIT 50 OFFSET ?',args+[offset])]


def mitigation_record(folder,key):
    require(isinstance(key,str) and len(key)<=40 and CVE.fullmatch(key),'Choose a valid CVE identifier.')
    with connect(folder/'feeds.sqlite') as db:
        rows={r['source']:r for r in db.execute(
            "SELECT source,updated,data FROM records WHERE id=? AND source IN ('cve','kev')",(key,))}
    require(rows,'Synchronize this CVE or KEV record before building a check.')
    source='cve' if 'cve' in rows else 'kev'
    row=rows[source]
    if source=='cve':
        require(json.loads(row['data']).get('status')=='PUBLISHED','Only published CVEs are eligible.')
    return dict(source=source,updated=row['updated'],digest=hashlib.sha256(row['data'].encode()).hexdigest())


def detail(folder,source,key):
    with connect(folder/'feeds.sqlite') as db:
        result=[]
        keys=[key]+[r[0] for r in db.execute('SELECT cve FROM aliases WHERE source=? AND id=?',(source,key))]
        if CVE.fullmatch(key):
            keys.extend(r[0] for r in db.execute("SELECT id FROM aliases WHERE cve=? AND source='ghsa' LIMIT 9",(key,)))
        for code in dict.fromkeys(keys[:10]):
            for r in db.execute('SELECT * FROM records WHERE id=? AND source IN ('+','.join('?' for _ in SOURCES)+')',(code,*SOURCES)):
                item=dict(r)
                item['data']=json.loads(item['data'])
                item['source_url']=SOURCES[r['source']]
                item['retrieved']=db.execute('SELECT at FROM sync WHERE source=?',(r['source'],)).fetchone()[0]
                item['history']=[dict(x) for x in db.execute('SELECT at,data FROM revisions WHERE source=? AND id=? ORDER BY at DESC,rowid DESC LIMIT 5',(r['source'],code))]
                result.append(item)
        return result


def numeric_release(value):
    """Only dotted, non-qualified numeric releases with unambiguous precedence."""
    if not isinstance(value,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,7}',value):
        return None
    result=tuple(map(int,value.split('.')))
    return result+(0,)*(8-len(result))


def in_version(build,entry):
    from .versions import semver
    if entry.get('changes'):
        return None
    start=entry.get('version')
    bounds=[k for k in ('lessThan','lessThanOrEqual') if k in entry]
    if not bounds:
        return True if start==build else None
    if len(bounds)!=1:
        return None
    kind=entry.get('versionType')
    parse={'semver':semver,'maven':numeric_release}.get(kind)
    if not parse:
        return None
    version,lower=parse(build),parse(start)
    if version is None or lower is None:
        return None
    end=entry[bounds[0]]
    if end=='*':
        return version>=lower
    if kind=='maven' and isinstance(end,str) and end.endswith('.*') and bounds==['lessThan']:
        base=numeric_release(end[:-2])
        if base is None:
            return None
        width=len(end.split('.'))-1
        return version>=lower and version[:width]==base[:width]
    upper=parse(end)
    if upper is None or upper<lower:
        return None
    return lower<=version and (version<upper or bounds==['lessThanOrEqual'] and version==upper)


def range_status(build,ranges):
    """Only compare OSV intervals when every event has unambiguous SemVer semantics."""
    from .versions import semver
    version=semver(build)
    if version is None:
        return 'unknown'
    affected=False
    for group in ranges:
        if group.get('type')!='SEMVER' or not group.get('events'):
            return 'unknown'
        opened=False
        last=None
        for event in group['events']:
            if len(event)!=1:
                return 'unknown'
            kind,raw=next(iter(event.items()))
            if raw=='0' and kind=='introduced' and last is None and not opened:
                opened=True
                lower=True
                continue
            bound=semver(raw) if isinstance(raw,str) else None
            if bound is None or (last is not None and bound<last):
                return 'unknown'
            last=bound
            if kind=='introduced' and not opened:
                opened=True
                lower=version>=bound
            elif kind in ('fixed','last_affected') and opened:
                affected |= lower and (version<bound or kind=='last_affected' and version==bound)
                opened=False
            else:
                return 'unknown'
        if opened:
            affected |= lower
    return 'affected' if affected else 'unaffected'


def applicable(build,a):
    if not build:
        return 'unknown'
    values=set()
    uncertain=False
    for entry in a.get('versions',[]):
        if isinstance(entry,str):
            if build==entry:
                values.add('affected')
            continue
        match=in_version(build,entry)
        if match is None:
            uncertain=True
        if match:
            values.add(entry.get('status'))
    if not values and a.get('ranges'):
        return range_status(build,a['ranges'])
    if not values and not uncertain and a.get('versions'):
        values.add(a.get('defaultStatus'))
    return next(iter(values)) if len(values)==1 and values<={'affected','unaffected'} else 'unknown'


def products(folder,term):
    require(isinstance(term,str) and 2<=len(term.strip())<=100,'Enter at least two product characters.')
    term=term.strip().lower()
    with connect(folder/'feeds.sqlite') as db:
        return [dict(row) for row in db.execute("""SELECT DISTINCT product,vendor FROM products
            WHERE product>=? AND product<? AND source IN ('cve','ghsa','osv') AND vendor NOT IN ('','unknown','n/a','[unknown]','unspecified')
            ORDER BY product,vendor LIMIT 30""",(term,term+chr(0x10ffff)))]


def components(data):
    raw=data.get('sbom') or {}
    if type(raw) is str:
        raw=json.loads(raw)
    require(isinstance(raw,dict))
    entries=raw.get('components',raw.get('packages',[]))
    require(isinstance(entries,list) and len(entries)<=500,'Import up to 500 components.')
    result=[]
    for row in [data,*entries]:
        require(isinstance(row,dict),'Each inventory component must be an object.')
        vendor=row.get('vendor') or row.get('publisher') or row.get('supplier') or ''
        if isinstance(vendor,dict):
            vendor=vendor.get('name','')
        purl=row.get('purl')
        if isinstance(purl,str) and purl.startswith('pkg:'):
            ecosystem=purl[4:].split('/')[0]
            vendor={'pypi':'PyPI','npm':'npm','cargo':'crates.io','nuget':'NuGet','gem':'RubyGems',
                    'composer':'Packagist','maven':'Maven','golang':'Go'}.get(ecosystem,vendor)
        part=dict(product=row.get('product') or row.get('name'),vendor=vendor,
                  version=row.get('version') or row.get('versionInfo',''))
        require(all(type(v) is str and len(v)<=200 for v in part.values()) and part['product'].strip(),
                'Enter a product name and check the SBOM fields.')
        result.append(part)
    return result


def correlate(folder,assets):
    found={}
    with connect(folder/'feeds.sqlite') as db:
        db.execute('BEGIN')
        for name,asset in assets.items():
            for comp in asset['components']:
                for r in db.execute("""SELECT p.*,r.score,r.title FROM products p JOIN records r USING(source,id)
                                       WHERE product=? ORDER BY p.source,p.id""",(comp['product'].strip().lower(),)):
                    vendor=comp['vendor'].strip().lower()
                    if vendor and r['vendor'] not in ('','unknown','n/a','unspecified',vendor):
                        continue
                    key=r['id']
                    aliases={a[0] for a in db.execute('SELECT cve FROM aliases WHERE source=? AND id=?',(r['source'],key))}
                    status=applicable(comp['version'],json.loads(r['detail'])) if vendor and vendor==r['vendor'] else 'unknown'
                    for cve in sorted(aliases or {key}):
                        if not CVE.fullmatch(cve):
                            continue
                        aux={a['source']:a for a in db.execute("""SELECT source,score,
                            CASE WHEN source='cve' THEN json_extract(data,'$.status') END AS status,
                            CASE WHEN source='kev' THEN json_extract(data,'$.action') END AS action
                            FROM records WHERE source IN ('cve','nvd','epss','kev') AND id=?""",(cve,))}
                        if 'cve' in aux and aux['cve']['status']=='REJECTED':
                            continue
                        score=max((v for v in [r['score'],*[aux[k]['score'] for k in ('cve','nvd') if k in aux]] if v is not None),default=None)
                        entry=dict(service=name,vendor=comp['vendor'],product=comp['product'],version=comp['version'],status=status,
                                   id=key,source=r['source'],cve=cve,score=score,kev='kev' in aux,
                                   action=str(aux['kev']['action'] or '')[:400] if 'kev' in aux else '',
                                   epss=aux['epss']['score'] if 'epss' in aux else None,title=r['title'][:145])
                        pair=(name,cve)
                        prior=found.get(pair)
                        rank={'affected':2,'unknown':1,'unaffected':0}
                        if not prior or rank[status]>rank[prior['status']]:
                            found[pair]=entry
                        require(len(found)<=50000,'Too many candidates. Narrow product names.')
    return sorted((r for r in found.values() if r['status']!='unaffected'),
                  key=lambda r:(r['status']!='affected',not r['kev'],-(r['score'] or 0),-(r['epss'] or 0),r['cve']))


def verify_db(folder):
    with connect(folder/'feeds.sqlite') as db:
        require(db.execute('PRAGMA quick_check').fetchone()[0]=='ok','Database integrity check failed')
        for src,count in db.execute('SELECT source,count FROM sync'):
            require(db.execute('SELECT count(*) FROM records WHERE source=?',(src,)).fetchone()[0]==count,
                    'Feed count mismatch. Run reconciliation.')


def kev_vectors(*sources):
    """Only explicit CVSS attack vectors. Network reachability does not establish HTTP exposure."""
    vectors = set()
    for source in sources:
        for score in json.loads(source or '[]'):
            vector = score.get('vector')
            if isinstance(vector, str):
                vectors.update(re.findall(r'(?:^|/)AV:([NALP])(?=/|$)', vector))
    if len(vectors) > 1:
        return 'conflict'
    if not vectors:
        return 'unknown'
    return {'N': 'network', 'A': 'adjacent', 'P': 'physical', 'L': 'local'}[vectors.pop()]


def kev_traffic(folder, query, library, active, complete, cache=None):
    """Page a consistent CISA catalog using indexed CVE and NVD lookups off the request loop."""
    term = query.get('term', '')
    group = query.get('group', 'all')
    offset = query.get('offset', 0)
    require(type(term) is str and len(term) <= 100 and type(offset) is int and 0 <= offset <= 1000000,
            'Use a shorter search or reset the page.')
    groups = ('all', 'network', 'gap', 'library', 'active', 'uncertain')
    require(group in groups, 'Choose a valid catalog filter.')
    needle = term.strip().casefold()
    totals = dict.fromkeys(groups, 0)
    results = []
    matches = 0
    with closing(sqlite3.connect((folder / 'feeds.sqlite').resolve().as_uri() + '?mode=ro',
                                 uri=True, timeout=1)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        sync = db.execute("SELECT at,count FROM sync WHERE source='kev'").fetchone()
        if not sync:
            return dict(at=None, totals=None, rows=[], total=None, complete=complete)
        key = (folder, tuple(map(tuple, db.execute(
            "SELECT * FROM sync WHERE source IN ('kev','cve','nvd') ORDER BY source"))))
        if cache is not None and cache.get('key') == key:
            records = cache['records']
        else:
            rows = db.execute("""
                SELECT k.id,k.title,json_extract(k.data,'$.published') AS added,
                       json_extract(k.data,'$.vendor') AS vendor,json_extract(k.data,'$.product') AS product,
                       json_extract(c.data,'$.scores') AS cve,json_extract(n.data,'$.scores') AS nvd
                FROM records k LEFT JOIN records c ON c.source='cve' AND c.id=k.id
                LEFT JOIN records n ON n.source='nvd' AND n.id=k.id
                WHERE k.source='kev' ORDER BY added DESC,k.id""")
            records = []
            for row in rows:
                require(CVE.fullmatch(row['id']), 'Refresh the KEV feed to repair an invalid identifier.')
                records.append(dict(id=row['id'], title=row['title'][:500], added=row['added'],
                                    vendor=row['vendor'], product=row['product'],
                                    vector=kev_vectors(row['cve'], row['nvd'])))
            require(len(records) == sync['count'], 'KEV catalog incomplete. Synchronize the feed again.')
            if cache is not None:
                cache.update(key=key, records=records)
    for row in records:
        code, vector = row['id'], row['vector']
        tags = {'all'}
        if vector == 'network':
            tags.add('network')
            if complete and code not in library and code not in active:
                tags.add('gap')
        elif vector in ('unknown', 'conflict'):
            tags.add('uncertain')
        if code in library:
            tags.add('library')
        if code in active:
            tags.add('active')
        for tag in tags:
            totals[tag] += 1
        if group not in tags or (needle and not any(needle in (row[k] or '').casefold()
                                                   for k in ('id', 'title', 'vendor', 'product'))):
            continue
        if offset <= matches < offset + 25:
            results.append(dict(id=code, title=row['title'][:500], added=row['added'], vector=vector,
                                sources=library.get(code, []), routes=active.get(code, [])))
        matches += 1
    if not complete:
        totals['gap'] = None
        require(group != 'gap', 'Restore worker health before checking for missing references.')
    return dict(at=sync['at'], totals=totals, rows=results, total=matches, complete=complete)
