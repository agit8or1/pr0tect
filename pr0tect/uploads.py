"""Service-bound malware inspection. No request content crosses the local machine."""
import asyncio
from collections import Counter
import json
import shutil
from pathlib import Path
import re
import sys
import time

from . import upload_database as db
from .profile import Invalid
from .transport import Refused, values

DATABASE=Path('/var/lib/clamav')
CERTS=Path('/etc/clamav/certs')
MAX_WAITING=8
MAX_PARTS=32


def payloads(request):
    """Support unencoded form data. Fail closed on ambiguous framing or nested MIME."""
    body=request.body
    headers=values(request.head.headers,b'content-type')
    if len(headers)>1:
        raise ValueError
    content=headers[0].strip() if headers else b''
    if not content.lower().startswith(b'multipart'):
        return [body]
    match=re.fullmatch(rb'multipart/form-data\s*;\s*boundary=("?)([0-9A-Za-z\x27()+_,./:=?-]{1,70})\1',content,re.I)
    if not match:
        raise ValueError
    marker=b'--'+match[2]
    if not body.startswith(marker+b'\r\n'):
        raise ValueError
    sections=body[len(marker)+2:].split(b'\r\n'+marker,MAX_PARTS+1)
    if len(sections)<2 or len(sections)>MAX_PARTS+1 or sections.pop() not in (b'--',b'--\r\n'):
        raise ValueError
    parts=[]
    for i,section in enumerate(sections):
        if i:
            if not section.startswith(b'\r\n'):
                raise ValueError
            section=section[2:]
        fields,sep,raw=section.partition(b'\r\n\r\n')
        if not sep or len(fields)>8192:
            raise ValueError
        keys={}
        for line in fields.split(b'\r\n'):
            k,colon,v=line.partition(b':')
            k=k.lower()
            if (not colon or k in keys or k not in (b'content-disposition',b'content-type')
                    or re.search(rb'[\x00-\x08\x0a-\x1f\x7f]',v)):
                raise ValueError
            keys[k]=v.strip().lower()
        if (not keys.get(b'content-disposition',b'').startswith(b'form-data;')
                or keys.get(b'content-type',b'').startswith(b'multipart')):
            raise ValueError
        if raw:
            parts.append(raw)
    return parts


async def terminate(proc):
    if proc:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()


class Uploads:
    def __init__(self,owner):
        self.owner=owner
        self.folder=DATABASE
        self.certs=CERTS
        self.config=owner.state.setdefault('uploads',dict(enabled=False,services={},versions={}))
        self.base=(owner.folder/'malware').resolve()
        self.phase=''
        self.next_try=0
        self.proc=None
        self.manifest=None
        self.loading=False
        self.error=''
        self.checked=None
        self.lock=asyncio.Lock()
        self.waiting=0
        self.stats={}
        self.wake=asyncio.Event()
        self.stamp=None

    @property
    def ready(self):
        return bool(self.proc and self.proc.returncode is None and self.manifest)

    def status(self):
        from .intelligence import binding
        items=self.owner.services()
        configured=self.config['services']
        info=self.manifest if self.ready else None
        daily=next((f for f in info['files'] if f['name']=='daily'),None) if info else None
        return dict(phase=self.phase,private=self.config.get('private',False),next=self.config.get('due'),
                    synced=self.config.get('synced'),enabled=self.config['enabled'],ready=bool(info),loading=self.loading,error=self.error,
                    checked=self.checked,worker=info,waiting=self.waiting,
                    stale=bool(daily and time.time()-daily['published']>72*3600),
                    existing=self.folder.is_dir() and self.certs.is_dir(),
                    services={name:dict(mode=rule['mode'],attached=name in items and rule['binding']==binding(items[name]),
                                        counts=dict(self.stats.get(name,{}))) for name,rule in configured.items()})

    def command(self,d,actor):
        # A failed settings write must not disable a previously enforced policy.
        previous=self.config.copy()
        stats=self.stats.copy()
        history=self.owner.state.get('events',[])
        self.config['services']=self.config['services'].copy()
        try:
            self._command(d,actor)
        except Exception:
            self.config.clear()
            self.config.update(previous)
            self.owner.state['events']=history
            self.stats=stats
            raise

    def _command(self,d,actor):
        from .intelligence import binding
        action=d.get('action')
        service=d.get('service','')
        rules=self.config['services']
        if not isinstance(service,str):
            raise Invalid('Select a service.')
        if action in ('setup','sync'):
            if self.loading or self.phase or (action=='sync' and not self.config.get('private')):
                raise Invalid('Wait for setup or the current update to finish.')
            if not db.supported():
                raise Invalid('Private setup requires Ubuntu 24.04 amd64. Use the system database instead.')
            self.config.update(enabled=True,private=True,due=0)
            self.next_try=0
            self.wake.set()
        elif action=='load' and not self.config.get('private'):
            self.config['enabled']=True
            self.wake.set()
        elif action=='stop' and not rules:
            self.config['enabled']=False
            self.wake.set()
        elif action=='off' and service in rules:
            del rules[service]
            self.stats.pop(service,None)
        elif action in ('monitor','block') and service in self.owner.services():
            if not self.ready or not self.config['enabled']:
                raise Invalid('Load and verify the scanner first.')
            identity=binding(self.owner.services()[service])
            if rules.get(service,{}).get('binding')!=identity:
                self.stats.pop(service,None)
            rules[service]=dict(mode=action,binding=identity)
        else:
            raise Invalid('Remove scanner assignments before stopping, or choose an HTTPS service.')
        self.owner.event('Upload inspection · '+action,service if action in ('off','block','monitor') else '',actor)
        self.owner.save()

    def fingerprint(self):
        return sorted((f.name,f.stat().st_mtime_ns,f.stat().st_size) for f in self.folder.iterdir()
                      if f.suffix in ('.cvd','.cld','.sign'))

    async def reload(self,root=None,candidate=None):
        if self.loading:
            return
        self.loading=True
        proc=None
        original=self.folder
        if candidate:
            self.folder=candidate
        try:
            if not db.memory_available():
                self.error='Not enough available memory to load a scanner safely. Free RAM and retry.'
                return
            before=self.fingerprint()
            self.checked=int(time.time())
            proc=await asyncio.create_subprocess_exec(sys.executable,'-IB',str(Path(__file__).with_name('upload_worker.py')),
                    str(self.folder),str(self.certs),env=db.environment(root) if root else None,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL)
            data=json.loads(await asyncio.wait_for(proc.stdout.readline(),120))
            versions={f['name']:f['revision'] for f in data['files']}
            if (set(versions)!={'main','daily','bytecode'} or data['signatures']<=0 or before!=self.fingerprint()
                or any(v<self.config['versions'].get(k,0) for k,v in versions.items())):
                raise ValueError
            async with self.lock:
                if not self.config['enabled']:
                    return
                prior=self.config.copy()
                self.config['versions']=versions
                if candidate:
                    now=int(time.time())
                    self.config.update(database=candidate.name,synced=now,due=now+21600)
                try:
                    self.owner.save()
                except OSError:
                    self.config.clear()
                    self.config.update(prior)
                    raise
                old=self.proc
                self.proc,proc=proc,None
                self.manifest,self.stamp,self.error=data,before,''
                original=self.folder
                self.owner.event('Upload signatures loaded',str(data['signatures']))
            await terminate(old)
        except (ValueError,KeyError,TypeError,OSError,TimeoutError):
            self.error=('Install ClamAV 1.5 and FreshClam on the VM. Wait for all three signed databases.'
                        if not self.folder.is_dir() or not self.certs.is_dir() else
                        'Load failed. Check FreshClam, detached signatures, file permissions, database versions and RAM.')
        finally:
            self.folder=original
            self.loading=False
            await terminate(proc)

    async def maintain(self):
        candidate=None
        try:
            self.phase='Verifying scanner packages'
            self.base.mkdir(mode=0o700,exist_ok=True)
            root=await db.runtime(self.base)
            self.certs=root/'etc/clamav/certs'
            active=self.config.get('database')
            if active and not re.fullmatch(r'database-[a-z0-9_]{8}',active):
                raise ValueError
            current=self.base/active if active else None
            if current and not self.ready:
                self.phase='Loading saved signatures'
                self.folder=current
                await self.reload(root)
            if not self.config['enabled'] or (self.ready and time.time()<self.config.get('due',0)):
                return
            self.phase='Fetching official ClamAV databases'
            candidate=await asyncio.to_thread(db.stage,self.base,current if current and current.is_dir() else None)
            await db.sync(self.base,root,candidate)
            self.phase='Verifying signatures and compiling a new worker'
            await self.reload(root,candidate)
            if self.folder==candidate and self.ready and self.config.get('database')==candidate.name:
                candidate=None
                if current:
                    await asyncio.to_thread(shutil.rmtree,current,True)
        except (ValueError,RuntimeError,OSError,TimeoutError):
            self.error=self.phase+' failed. Check outbound HTTPS, package availability, disk space and FreshClam limits.'
        finally:
            if candidate and self.config.get('database')!=candidate.name:
                await asyncio.to_thread(shutil.rmtree,candidate,True)
            self.phase=''
            self.next_try=time.time()+(3600 if self.ready else 300) if self.error else 0

    async def loop(self):
        try:
            while True:
                force=self.wake.is_set()
                self.wake.clear()
                if self.config['enabled'] and self.config.get('private'):
                    now=time.time()
                    if now>=self.next_try and (not self.ready or now>=self.config.get('due',0)):
                        await self.maintain()
                elif self.config['enabled']:
                    try:
                        changed=self.stamp!=self.fingerprint()
                    except OSError:
                        changed=True
                    if force or ((changed or not self.ready) and time.time()>=self.next_try):
                        await self.reload()
                elif self.proc:
                    await self.close()
                try:
                    await asyncio.wait_for(self.wake.wait(),60)
                except TimeoutError:
                    pass
        finally:
            await self.close()

    async def close(self):
        async with self.lock:
            proc,self.proc=self.proc,None
            self.manifest=None
            await terminate(proc)

    async def scan(self,parts):
        if not self.ready or self.waiting>=MAX_WAITING:
            raise OSError
        self.waiting+=1
        try:
            async with asyncio.timeout(5):
                async with self.lock:
                    if not self.ready:
                        raise OSError
                    proc=self.proc
                    try:
                        for part in parts:
                            proc.stdin.write(len(part).to_bytes(4,'big')+part)
                            await proc.stdin.drain()
                            answer=await proc.stdout.readline()
                            if answer in (b'detected\n',b'restricted\n'):
                                return answer.strip().decode()
                            if answer!=b'clean\n':
                                raise OSError
                        return 'clean'
                    except BaseException:
                        # Never reuse a pipe with a pending or truncated verdict.
                        self.proc=None
                        self.manifest=None
                        self.error='Scanner interrupted. Retrying automatically.'
                        self.next_try=time.time()+10
                        self.wake.set()
                        await terminate(proc)
                        raise
        finally:
            self.waiting-=1

    async def inspect(self,item,req,trace):
        from .intelligence import binding
        if not req.body:
            return
        name=item.c['name']
        rule=self.config['services'].get(name)
        if not rule:
            return
        started=time.monotonic()
        stats=self.stats.setdefault(name,Counter())
        stats['requests']+=1
        verdict='unavailable'
        if rule['binding']==binding(item):
            try:
                parts=payloads(req)
                verdict=await self.scan(parts)
            except ValueError:
                verdict='unsupported'
            except (OSError,TimeoutError):
                pass
        if self.config['services'].get(name) is not rule or rule['binding']!=binding(item):
            verdict='unavailable'
        trace.update(upload=verdict,upload_mode=rule['mode'],upload_ms=round((time.monotonic()-started)*1000,2))
        stats[verdict]+=1
        if verdict!='clean' and rule['mode']=='block':
            stats['denied']+=1
            error=Refused({'unsupported':400,'unavailable':503}.get(verdict,403))
            error.reason={'detected':'Upload malware','restricted':'Upload scanner restriction',
                          'unsupported':'Unsupported upload framing','unavailable':'Upload inspection unavailable'}[verdict]
            raise error
