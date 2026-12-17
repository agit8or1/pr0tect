"""Private signed CRS staging and reviewed pool replacement."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen
import zipfile

import h11

from .inventory import RULES, SETUP, inventory, policy_rules
from .profile import Invalid
from .transport import Message, Refused
from .waf import Firewall

KEY = '36006F0E0BA167832158821138EEACA1AB8A6E72'
BASE = 'https://github.com/coreruleset/coreruleset/releases/download/'
DEFAULT = dict(mode='block',level=1,threshold=5,outbound=0,rule='',route='',arg='')


def require(test, message):
    if not test:
        raise Invalid(message)


def download(url, limit=8388608):
    with urlopen(Request(url,headers={"User-Agent":"pr0tect CRS verifier"}),timeout=15) as response:
        require(response.url.startswith('https://'),'Unexpected release redirect.')
        value = response.read(limit+1)
        require(0<len(value)<=limit,'Invalid release size.')
        return value


def latest(lts=False):
    base = 'https://api.github.com/repos/coreruleset/coreruleset/releases'
    if lts:
        releases = json.loads(download(base+'?per_page=40'))
        options = [r for r in releases if not r['prerelease'] and not r['draft']
                   and '(LTS)' in (r.get('name') or '') and re.fullmatch(r'v4\.\d+\.\d+',r['tag_name'])]
        require(options,'No official 4.x LTS release found. Previous selection retained.')
        doc = max(options,key=lambda r:tuple(map(int,r['tag_name'][1:].split('.'))))
    else:
        doc = json.loads(download(base+'/latest'))
    tag = doc['tag_name']
    require(re.fullmatch(r'v\d+\.\d+\.\d+',tag),'Unrecognized release.')
    name = 'coreruleset-'+tag[1:]+'-minimal.zip'
    assets = {x['name']:x for x in doc['assets']}
    require(name in assets and name+'.asc' in assets,'Signed release unavailable.')
    return dict(channel='4.x LTS' if lts else 'latest',version=tag[1:],name=name,digest=assets[name].get('digest'))


def verify(folder, release):
    url = BASE+'v'+release['version']+'/'+release['name']
    payload = download(url)
    digest = 'sha256:'+hashlib.sha256(payload).hexdigest()
    require(not release['digest'] or release['digest']==digest,'Release checksum mismatch.')
    with tempfile.TemporaryDirectory(dir=folder) as home:
        def gpg(*args):
            return subprocess.run(['gpg','--no-options','--batch','--homedir',home,'--no-auto-key-retrieve',
                                   *args],cwd=home,capture_output=True,timeout=12,check=True).stdout
        for name,data in [('rules.zip',payload),('rules.asc',download(url+'.asc',65536)),
                          ('key.asc',download('https://coreruleset.org/security.asc',65536))]:
            (Path(home)/name).write_bytes(data)
        gpg('--import','key.asc')
        status = gpg('--status-fd','1','--verify','rules.asc','rules.zip').decode()
        require('[GNUPG:] VALIDSIG '+KEY+' ' in status and not re.search('REVKEYSIG|EXPKEYSIG|EXPSIG|KEYREVOKED',status),
                'Invalid or revoked CRS signing key.')
        with zipfile.ZipFile(Path(home)/'rules.zip') as archive:
            require(sum(f.file_size for f in archive.infolist())<32*1024**2,'Archive too large.')
            for entry in archive.infolist():
                path = Path(entry.filename)
                if len(path.parts)==3 and path.parent.name=='rules' and path.suffix in ('.conf','.data'):
                    target = folder/RULES/path.name
                elif len(path.parts)==2 and path.name=='crs-setup.conf.example':
                    target = folder/SETUP
                else:
                    continue
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as out:
                    out.write(archive.read(entry))
    expected = [str(p.relative_to(folder)) for p in (folder/RULES).glob('*')]+[SETUP]
    data = inventory(folder,expected)
    require(not data['errors'],', '.join(data['errors'][:3]))
    return dict(version=release['version'],expected=expected,hashes=data['hashes'],digest=digest)


def validate(policy, manifest):
    require(isinstance(policy,dict) and set(policy)==set(DEFAULT) and
            all(type(policy[k]) is type(v) for k,v in DEFAULT.items()) and
            policy['mode'] in ('block','monitor') and 1<=policy['level']<=4
            and 0<=policy['outbound']<=20 and 1<=policy['threshold']<=20,'Select a mode, level 1–4 and threshold 1–20.')
    if policy['rule']:
        require(any(r['id']==policy['rule'] and r['tags'] and r['loaded'] and r['directive']=='SecRule'
                    and not r['source'].startswith('REQUEST-949') for r in manifest['rows']),
                'Select a loaded attack rule. Control rules cannot be excluded.')
        require(re.fullmatch(r'/[A-Za-z0-9/_-]{0,128}',policy['route']) and
                re.fullmatch(r'[A-Za-z0-9_]{0,64}',policy['arg']),'Use an exact simple path and optional argument name.')
    else:
        require(not policy['route'] and not policy['arg'],'Specify one rule for the exception.')


def loaded_attacks(manifest):
    accepted=set(manifest['accepted_ids'])
    return {r['id'] for r in manifest['rows'] if r['tags'] and r['directive']=='SecRule' and r['id'] in accepted}


def diff(before,after):
    a,b = ({r['id']:r for r in m['rows']} for m in (before,after))
    old,new=loaded_attacks(before),loaded_attacks(after)
    return dict(attacks=dict(before=len(old),after=len(new),added=sorted(new-old),removed=sorted(old-new)),
                added=sorted(b.keys()-a.keys()),removed=sorted(a.keys()-b.keys()),
                changed=sorted(k for k in a.keys() & b.keys() if a[k]!=b[k]))


def service_impact(current, candidate, services):
    """Compare each distinct pair of configured worker pools once."""
    groups = {}
    for name, _ in services:
        pair = (name if name in current else '', name if name in candidate else '')
        groups.setdefault(pair, []).append(name)
    result = []
    for (old, new), names in groups.items():
        before, after = current[old].manifest, candidate[new].manifest
        a = policy_rules(before) if before else None
        b = policy_rules(after)
        change = None
        if a is not None and b is not None:
            change = dict(added=sorted(b.keys()-a.keys()), removed=sorted(a.keys()-b.keys()),
                          revised=sorted(k for k in a.keys() & b.keys() if a[k] != b[k]))
        result.append(dict(services=names, before=None if a is None else len(a),
                           after=None if b is None else len(b), changes=change,
                           previous=before['settings'] if before else {}, proposed=after['settings']))
    return result


def service_selection(routes):
    return [(n, s.c['host'], getattr(s, 'instance', None)) for n, s in routes.items.items()
            if s.c['kind'] == 'https']


class Rulesets:
    def __init__(self,folder):
        self.folder = folder/'rulesets'
        self.folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path = self.folder/'selection.json'
        self.state = json.loads(self.path.read_text()) if self.path.exists() else dict(
            current=dict(release={},policies={}),previous=None,checked=None,updated=None,
            latest=None,error='',history=[])
        for config in (self.state['current'],self.state['previous']):
            if config:
                for policy in config['policies'].values():
                    policy.setdefault('outbound',0)
        self.pending = None
        self.lock = asyncio.Lock()
        self.pools = {'':Firewall()}
        self.draining = set()

    @property
    def manifest(self):
        return self.pools[''].manifest

    @property
    def available(self):
        return all(p.available for p in self.pools.values())

    def save(self,**updates):
        new = dict(self.state,**updates)
        with tempfile.NamedTemporaryFile('w',dir=self.folder,delete=False) as f:
            json.dump(new,f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name,self.path)
        self.state = new

    def status(self):
        offer=self.state.get('stable')
        installed=self.manifest['package'].split('-')[0] if self.pools and self.manifest else ''
        newer=bool(offer and re.fullmatch(r'\d+\.\d+\.\d+',installed) and
                   tuple(map(int,offer['version'].split('.')))>tuple(map(int,installed.split('.'))))
        return dict({k:self.state[k] for k in ('latest','checked','updated','error','history')},
                    stable=offer,stable_checked=self.state.get('stable_checked'),newer=newer,
                    rollback=bool(self.state['previous']),policies=self.state['current']['policies'],
                    workers={k:p.health() for k,p in self.pools.items()})

    async def build(self,config):
        pools = {}
        rel = config['release']
        path = self.folder/rel['folder'] if rel else Path('/')
        try:
            for name,policy in {'':{},**config['policies']}.items():
                if name:
                    validate(policy,pools[''].manifest)
                opts = {k:rel[k] for k in ('expected','version','hashes') if rel}
                pool = pools[name] = Firewall(path,policy=policy,**opts)
                await pool.start()
                require(pool.manifest['hashes']==pools[''].manifest['hashes'],'Inconsistent service inventories.')
            return pools
        except BaseException:
            await self.retire(pools)
            raise

    async def start(self):
        self.pools = await self.build(self.state['current'])

    async def retire(self,pools):
        while any(p.waiting for p in pools.values()):
            await asyncio.sleep(.05)
        await asyncio.gather(*(p.close() for p in pools.values()))

    async def close(self):
        await self.retire(self.pools)
        await asyncio.gather(*self.draining)

    async def inspect_service(self,name,*args,origin=None):
        pool = self.pools.get(name,self.pools[''])
        outbound = pool.manifest['settings']['response']
        if outbound and origin is None:
            raise Refused(503)
        result = await pool.inspect(*args,origin=origin if outbound else None)
        return dict(result,mode=pool.options['policy'].get('mode','block'),crs=pool.manifest['package'])

    async def regression(self,pools,services):
        results = []
        for name,host in [('', 'site.example'),*services]:
            pool = pools.get(name,pools[''])
            for tag,target in [('normal','/'),('markup','/?q=%3Cscript%3Ealert(1)%3C/script%3E')]:
                req = Message(h11.Request(method='GET',target=target,headers=[
                    ('Host',host),('User-Agent','client'),('Accept','*/*')]),b'')
                result = await pool.inspect(req,'127.0.0.1','127.0.0.1',443)
                expected = tag=='markup' and pool.options['policy'].get('mode')!='monitor'
                require(result['blocked']==expected and (tag=='normal' or result['ids']),
                        'Regression failed for '+(name or 'default')+' / '+tag)
                results.append(dict(service=name,test=tag,**result))
            if pool.manifest['settings']['response']:
                for tag,body in [('ordinary response',b'Welcome'),
                                 ('directory listing',b'<title>Index of /</title><h1>Index of /</h1>')]:
                    async def origin(ids):
                        return Message(h11.Response(status_code=200,headers=[('Content-Type','text/html')]),body)
                    req = Message(h11.Request(method='GET',target='/',headers=[
                        ('Host',host),('User-Agent','client'),('Accept','*/*')]),b'')
                    result = await pool.inspect(req,'127.0.0.1','127.0.0.1',443,origin=origin)
                    listing = tag=='directory listing'
                    policy = pool.options['policy']
                    expected = listing and policy['mode']=='block' and policy['outbound']<=4
                    require(result['response']=='response' and result['blocked']==expected and
                            (not listing or '950130' in result['response_ids']),
                            'Response inspection regression failed for '+name+' / '+tag)
                    results.append(dict(service=name,test=tag,**result))
        return results

    async def request(self,op,data,actor,routes):
        async with self.lock:
            try:
                return await self.change(op,data,actor,routes)
            except (Invalid,OSError,ValueError,KeyError,Refused,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
                reason = str(exc)[:240] if isinstance(exc,(Invalid,OSError)) else 'Release verification failed. Check GPG and network access.'
                if op in ('stage','check','lts','approve','discover','preview'):
                    self.save(error=reason)
                raise Invalid(reason) from None

    async def change(self,op,data,actor,routes):
        now = int(time.time())
        if op in ('check','lts','discover','preview'):
            release = await asyncio.to_thread(latest,True) if op=='lts' else await asyncio.to_thread(latest)
            changes={} if op=='lts' else dict(stable=release,stable_checked=now)
            if op!='discover':
                changes.update(latest=release,checked=now)
            self.save(**changes,error='' if op!='discover' else self.state['error'])
            if op!='preview':
                return self.status()
            # Check and stage under the same lock. A background job cannot switch channels.
            if self.manifest and self.manifest['package'].split('-')[0]==release['version']:
                return dict(current=True,version=release['version'])
            op='stage'
        current = self.state['current']
        selection = service_selection(routes)
        services = [(n, host) for n, host, _ in selection]
        candidate = json.loads(json.dumps(current))
        if op=='policy':
            name = data['service']
            require(name in dict(services),'Select a configured HTTPS service.')
            if data['policy'] is None:
                candidate['policies'].pop(name,None)
            else:
                validate(data['policy'],self.manifest)
                candidate['policies'][name] = data['policy']
            require(len(candidate['policies'])<=8,'Limit of eight dedicated policy pools.')
        elif op=='stage':
            require(self.manifest,'No worker inventory available. Check worker status first.')
            require(not self.manifest['modified'] and not self.manifest['extras'],
                    'Local CRS changes found. Review manually before replacing this ruleset.')
            release = self.state['latest']
            require(release and now-self.state['checked']<86400,'Check official releases first.')
            installed = self.manifest['package'].split('-')[0]
            require(tuple(map(int,release['version'].split('.')))>tuple(map(int,installed.split('.'))),
                    'No newer verified release is available.')
            # Bound abandoned downloads. Preserve both selectable releases and pending approval.
            retained = {v['release'].get('folder') for v in (current,self.state['previous']) if v}
            if self.pending:
                retained.add(self.pending['config']['release'].get('folder'))
            for old in self.folder.glob('stage-*'):
                if old.name not in retained and old.is_dir() and not old.is_symlink():
                    shutil.rmtree(old)
            path = Path(tempfile.mkdtemp(prefix='stage-',dir=self.folder)).resolve()
            try:
                rel = await asyncio.to_thread(verify,path,release)
            except BaseException:
                shutil.rmtree(path,ignore_errors=True)
                raise
            candidate['release'] = dict(rel,folder=path.name)
        elif op=='rollback':
            candidate = self.state['previous']
            require(candidate,'No previous selection.')
        elif op=='approve':
            pending,self.pending = self.pending,None
            require(pending and pending['actor']==actor and pending['ticket']==data['ticket']
                    and pending['until']>time.monotonic() and selection==pending['selection'],
                    'Review expired or services changed. Preview again.')
            candidate = pending['config']
            require(set(candidate['policies'])<=dict(services).keys(),'Service no longer available.')
        else:
            raise Invalid('Unknown operation.')
        pools = await self.build(candidate)
        try:
            manifest = pools[''].manifest
            if candidate['release']==current['release']:
                require(manifest['hashes']==self.manifest['hashes'],'Rule files changed outside the gateway.')
            tests = await self.regression(pools,services)
            require(selection == service_selection(routes), 'Services changed during validation. Preview again.')
            if op!='approve':
                impact = service_impact(self.pools, pools, services)
                ticket = secrets.token_urlsafe()
                self.pending = dict(actor=actor,ticket=ticket,config=candidate,until=time.monotonic()+300,
                                    selection=selection,hashes=manifest['hashes'],operation=op)
                return dict(ticket=ticket,impact=impact,tests=tests,version=manifest['package'],policies=candidate['policies'],
                            changes=diff(self.manifest,manifest),digest=candidate['release'].get('digest'))
            require(manifest['hashes']==pending['hashes'],'Files changed. Preview again.')
            record = dict(time=now,actor=actor,operation=pending['operation'],version=manifest['package'],
                          policies=candidate['policies'])
            self.save(previous=current,current=candidate,error='',history=[record,*self.state['history'][:19]],
                      updated=now if candidate['release']!=current['release'] else self.state['updated'])
            old,self.pools = self.pools,pools
            task = asyncio.create_task(self.retire(old))
            self.draining.add(task)
            task.add_done_callback(self.draining.discard)
            try:
                routes.settings.load_catalog(manifest=manifest)
            except OSError:
                self.state['error'] = 'Applied, but signature baseline could not be saved. Check storage.'
            return self.status()
        finally:
            if pools is not self.pools:
                await self.retire(pools)
