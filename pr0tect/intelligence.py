"""Managed gateway intelligence. Never send service or request data to advisory sources."""
import asyncio
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from urllib.parse import unquote_to_bytes

from . import intel_feeds as feeds, patches, assessments, intel_lab
from .uploads import Uploads
from . import advisory_drafts
from .network_feed import Reputation, load as network_reload
from .coverage import fingerprint
from .gateway_settings import post, require
from .profile import Invalid, _unique

PERIOD=dict(cve=3600,kev=3600,nvd=7200,epss=86400,attack=604800,osv=86400,vendor=86400,
            ghsa=21600,drop=86400,signatures=21600,ai=3600,regression=86400,reconcile=604800)
POLICY=dict(mode='manual',human=True,start=0,end=24,samples=500,hours=24,template='')
PROVIDER=dict(enabled=False,provider='local',model='',reviewer='',price=0,budget=0)
EXTERNAL={'openai':'https://api.openai.com/v1/chat/completions',
          'mistral':'https://api.mistral.ai/v1/chat/completions'}


def now():
    return int(time.time())


def binding(s):
    # Preserve existing rule associations across health policy and drain changes.
    identity={k:v for k,v in s.route.items() if k not in ('interval','recovery','draining','sticky','dispatch')}
    return fingerprint([s.c[k] for k in ('name','kind','host','port','address','upstream','identity')]+[identity,s.context])


class Intelligence:
    def __init__(self,app,storage):
        self.app=app
        self.folder=storage/'intelligence'
        feeds.init(self.folder)
        self.path=self.folder/'control.json'
        self.pack=patches.load_pack()
        self.state=dict(schema=1,assets={},policies={},rules={},jobs={},events=[],suspend=False,
                        ai=dict(PROVIDER),spend={},token='',pack=self.pack['version'])
        if self.path.exists():
            self.state=json.loads(self.path.read_bytes(),object_pairs_hook=_unique)
            require(self.state['schema']==1,'Unsupported intelligence state.')
        self.state.setdefault('token','')
        intel_lab.unlock(self)
        self.sealed_token=self.state['token'] if self.state.get('credential') else None
        self.kev_cache = {}
        self.kev_lock = asyncio.Lock()
        self.lab_lock=asyncio.Lock()
        self.test_lock=asyncio.Lock()
        self.uploads=Uploads(self)
        self.reputation=Reputation(self)
        self.state['pack']=self.pack['version']
        self.summary_cache=None
        self.state.setdefault('rates',[0,0])
        self.state.setdefault('provider_check',None)
        self.sources=feeds.inspect_db(self.folder)
        self.recent=feeds.recent(self.folder)
        self.kev_events=feeds.kev_window(self.folder)
        self.findings=[]
        self.analyzed=None
        self.validation={}
        self.match_lock=asyncio.Lock()
        self.progress={}
        self.tallies={}
        self.wake=asyncio.Event()
        for n,(name,period) in enumerate(PERIOD.items()):
            job=self.state['jobs'].setdefault(name,dict(interval=period,due=now()+45+n*15,last=None,
                    paused=name in ('ai','drop'),running=False,error='',failures=0))
            # Older installations already have records but no publication index.
            if name in ('kev','cve') and name in self.sources and name not in self.recent and not job['paused'] and not job['error']:
                job['due']=now()
            if job['running']:
                job.update(running=False,due=now(),error='Interrupted. Retry scheduled.')
        self.save()

    def save(self):
        with tempfile.TemporaryDirectory(dir=self.folder) as d:
            path=Path(d)/'state'
            with path.open('x') as f:
                os.fchmod(f.fileno(),0o600)
                disk=dict(self.state)
                token=disk.pop('token','')
                if token and (not disk.get('credential') or token!=getattr(self,'sealed_token',None)):
                    disk['credential']=intel_lab.credential(self,token)
                    self.state['credential']=disk['credential']
                    self.sealed_token=token
                json.dump(disk,f,allow_nan=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path,self.path)

    def event(self,action,name,actor='scheduler',reason=''):
        self.state['events']=[dict(at=now(),action=action,name=name,actor=actor,reason=reason),*self.state['events'][:499]]

    def services(self):
        return {name:s for name,s in self.app.listeners.items.items() if s.c['kind']=='https'}

    def active_assets(self):
        items=self.services()
        return {k:v for k,v in self.state['assets'].items() if k in items and v['binding']==binding(items[k])}

    def pool_for(self,service):
        fw=getattr(self.app,'firewall',None)
        return fw.pools.get(service,fw.pools['']) if fw else None

    async def validate_rule(self,rule,service=''):
        async with self.test_lock:
            return await self._validate_rule(rule,service)

    async def _validate_rule(self,rule,service=''):
        # Worker options originate in the selected local pool, never in a proposal.
        pool=self.pool_for(service)
        if pool is None:
            return await asyncio.to_thread(patches.isolated,rule)
        require(pool.manifest and pool.health()['ready'],'Wait for both WAF workers before testing.')
        settings=dict(pool.options,hashes=pool.manifest['hashes'])
        # Exercise denial in the disposable engine only. Never change the running mode.
        if settings.get('policy'):
            settings['policy']=dict(settings['policy'],mode='block')
        result=await asyncio.to_thread(patches.isolated,rule,(str(pool.root),settings))
        require(pool is self.pool_for(service) and pool.health()['ready'] and
                result['native']['version']==pool.manifest['package'],'Worker configuration changed. Retry the check.')
        return result

    def validated(self,name):
        return name in self.validation and self.validation[name] is self.pool_for('')

    async def correlate(self,update=None):
        async with self.match_lock:
            assets=self.active_assets()
            if update:
                name,asset=update
                assets[name]=asset
            findings=await asyncio.to_thread(feeds.correlate,self.folder,assets)
            # Validate only mapped, signed templates. No advisory text enters the matcher.
            affected={f['cve'] for f in findings if f['status']=='affected'}
            for template in self.pack['rules']:
                if template['cve'] in affected and not self.validated(template['name']):
                    try:
                        report=await self.validate_rule(template)
                        if report.get('native'):
                            self.validation[template['name']]=self.pool_for('')
                    except (ValueError,OSError,subprocess.SubprocessError):
                        self.event('Validation withheld',template['name'],reason='Check the native WAF worker.')
            if update:
                require(name in self.services() and asset['binding']==binding(self.services()[name]),'Service changed. Reload inventory.')
                require(self.active_assets()|{name:asset}==assets,'Inventory changed. Try again.')
                self.state['assets'][name]=asset
            if assets==self.active_assets():
                self.findings=findings
                self.analyzed=now()

    def assessment(self):
        return assessments.assessment(self)

    def priorities(self,query):
        return assessments.priorities(self,query)

    def review_queue(self):
        linked={c for r in self.app.settings.signatures.values() for c in r['cves']}
        linked.update(r['cve'] for r in self.pack['rules'])
        start=time.strftime('%Y-%m-%d',time.gmtime(now()-6*86400))
        return {k:[r for r in rows if r['day']>=start and r['id'] not in linked]
                for k,rows in self.recent.items()}

    def sync_status(self):
        jobs=self.state['jobs']
        at=now()
        return dict(at=at,jobs={k:dict(j) for k,j in jobs.items()},progress=dict(self.progress),
                    sources=self.sources,review={k:len(v) for k,v in self.review_queue().items()})

    def summary(self):
        jobs=self.state['jobs']
        rules=list(self.state['rules'].values())
        assets=self.active_assets()
        ready=bool(assets and 'cve' in self.sources and self.analyzed is not None)
        customers=getattr(self.app,'customers',None)
        identity=(tuple((k,a['binding']) for k,a in assets.items()),
                  tuple((k,bool(s.server and s.server.is_serving()),bool(customers and customers.paused(s)))
                        for k,s in self.services().items()), self.state['suspend'],
                  tuple((r['id'],r['state'],r['binding']) for r in rules),
                  tuple(k for k in self.validation if self.validated(k)))
        cache=self.summary_cache
        if cache and cache[0] is self.findings and cache[1]==identity:
            totals=cache[2].copy()
        else:
            totals=assessments.coverage_totals(self.assessment())
            self.summary_cache=(self.findings,identity,totals.copy())
        if 'kev' not in self.sources:
            for key in ('exploited','kev_gap','kev_open','gap_kevs'):
                totals[key]=None
        changes=assessments.changes(self)
        times=[v['at'] for v in self.sources.values()]
        sync={}
        for source in ('kev','cve'):
            job=jobs[source]
            sync[source]=('Paused' if job['paused'] else 'Syncing' if job['running'] else
                          'Retry due' if job['error'] else 'Queued' if source not in self.recent else 'Ready')
        upload=self.uploads.status()
        return dict(network_count=sum(map(len,self.reputation.index.values())) or None,
                    network_assigned=len(self.reputation.rules),network_stale=self.reputation.stale(),
                    lab_failed=sum(not r['ok'] for r in self.state.get('lab',[])),kev_changes=len(changes) if 'kev' in self.sources else None,
                    kev_added=sum(r['kind']=='added' for r in changes) if 'kev' in self.sources else None,
                    upload_signatures=upload['worker']['signatures'] if upload['ready'] else None,
                    upload_enabled=upload['enabled'],upload_loading=upload['loading'],
                    upload_services=len(upload['services']),upload_stale=upload['stale'],
                    upload_error=bool(upload['error'] or any(not r['attached'] for r in upload['services'].values())),
                    templates=len(self.pack['rules']),template_cves=len({t['cve'] for t in self.pack['rules'] if t['cve']}),
                    sync=sync,active_job=next((k for k,j in jobs.items() if j['running']),None),cve_checks=sum(r['library']=='custom-cve' and r['state']!='retired' for r in rules),review={k:len(v) for k,v in self.review_queue().items()},cves=self.sources.get('cve',{}).get('count'),kev=self.sources.get('kev',{}).get('count'),
                    pending=sum(r['state']=='pending' for r in rules),last=max(times,default=None),
                    due=min((j['due'] for j in jobs.values() if not j['paused']),default=None),
                    failures=sum(bool(j['error']) for j in jobs.values()),sources=len(self.sources),
                    ai=sum(r['library']=='ai' for r in rules),suspended=self.state['suspend'],
                    inventoried=len(assets),services=len(self.services()),analyzed=self.analyzed,
                    **{k:v if ready else None for k,v in totals.items()})

    def view(self):
        state=self.state
        assets=self.active_assets()
        keys=state['rules']
        service=self.services()
        return dict(at=now(),summary=self.summary(),reputation=self.reputation.status(),lab=state.get('lab',[]),uploads=self.uploads.status(),sources=self.sources,urls=feeds.SOURCES,
                    assets={k:dict({a:b for a,b in v.items() if a!='components'},imports=len(v['components'])-1) for k,v in assets.items()},
                    findings=[r for r in self.findings if r['service'] in assets][:500],
                    jobs=state['jobs'],events=state['events'],progress=self.progress,
                    rates=state['rates'],provider_check=state['provider_check'],month=time.strftime('%Y-%m',time.gmtime()),
                    config=state['ai'],has_token=bool(state['token']),spend=state['spend'],
                    policies=state['policies'],defaults=POLICY,pack=self.pack,
                    rules=[dict(r,attached=r['service'] in service and binding(service[r['service']])==r['binding'],
                                observed=self.tallies.get(k,{})) for k,r in keys.items()])

    def inspect(self,item,head,trace=None):
        if self.state['suspend'] or not self.state['rules']:
            return None
        path=unquote_to_bytes(head.target.partition(b'?')[0]).decode('utf-8','replace')
        verb=head.method.decode('ascii')
        blocked=None
        for k,r in self.state['rules'].items():
            if r['service']!=item.c['name'] or r['state'] not in ('monitor','block') or r['binding']!=binding(item):
                continue
            stat=self.tallies.setdefault(k,dict(samples=0,hits=0,start=now(),methods={},slow=0))
            start=time.perf_counter_ns()
            hit=patches.matches(r['rule'],path,verb)
            stat['slow']+=int(time.perf_counter_ns()-start>1000000)
            stat['samples']+=1
            stat['methods'][verb]=stat['methods'].get(verb,0)+1
            if hit:
                stat['hits']+=1
                if trace is not None:
                    trace.setdefault('patch_matches', []).append(
                        dict(id=k, cve=r['rule'].get('cve') or None, mode=r['state']))
                if r['state']=='block':
                    blocked=k
        return blocked

    def template(self,name):
        rule=next((r for r in self.pack['rules'] if r['name']==name),None)
        require(rule is not None,'Select a signed mitigation.')
        return rule

    async def build_check(self,service,d,actor,*,assist=False):
        fields={'service','cve','path','method','reason'}
        if assist:
            fields.add('labels')
        require(set(d)==fields and service in self.services(),
                'Choose an HTTPS service and a documented mitigation.')
        require(isinstance(d['path'],str) and len(d['path'])<=1024,'Enter up to eight exact paths.')
        routes=[line.strip() for line in d['path'].splitlines() if line.strip()]
        require(1<=len(routes)<=8 and len(set(routes))==len(routes),'Enter one to eight distinct paths.')
        for path in routes:
            patches.validate_literal(path,d['method'])
        reason=d['reason']
        require(isinstance(reason,str) and 12<=len(reason.strip())<=320 and reason.isprintable(),
                'Explain the documented mitigation in 12–320 characters.')
        expected=binding(self.services()[service])
        record=await asyncio.to_thread(feeds.mitigation_record,self.folder,d['cve'])
        review=None
        cfg=self.state['ai']
        if assist:
            def current():
                item=self.services().get(service)
                require(item and binding(item)==expected and cfg is self.state['ai'] and not self.state['suspend'],
                        'Service or provider changed. Retry after reviewing the current settings.')
            options=advisory_drafts.choices(routes,d['labels'])
            review=await advisory_drafts.review(self,service,d['cve'],d['method'],options,current)
            routes=[routes[i-1] for i in review['include']]
        rule=dict(kind='manual-cve',name=d['cve'],cve=d['cve'],method=d['method'],route=routes[0],prefix=False,
                  source=record,risk=reason.strip())
        if review:
            rule['controls']=review['controls']
        if len(routes)>1:
            rule['additional']=routes[1:]
        require(service in self.services() and binding(self.services()[service])==expected,'Service changed.')
        await self.propose(service,d['cve'],actor,ai=review,custom=rule)

    async def propose(self,service,name,actor,ai=None,custom=None,*,pending_only=False):
        item=self.services()[service]
        expected=binding(item)
        pool=self.pool_for(service)
        rule=dict(custom or self.template(name))
        config=self.state['ai']
        if ai:
            require(rule['method'] in ('ANY',ai['method']), 'Method is outside the reviewed mitigation.')
            rule['method']=ai['method']
        try:
            report=await self.validate_rule(rule,service)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            raise Invalid('Isolated rule validation failed. Check the path, worker and CRS installation.') from None
        if custom:
            require(report.get('native'),'Native WAF validation is required for a custom CVE check.')
            require(rule['source']==await asyncio.to_thread(feeds.mitigation_record,self.folder,name),
                    'The advisory changed. Review the source and try again.')
        require(self.pool_for(service) is pool and self.services().get(service) is item and expected==binding(item),'Service or workers changed.')
        require(not self.state['suspend'] and (not ai or self.state['ai'] is config and config['enabled']),'Automation suspended.')
        require(not any(r['service']==service and patches.overlaps(r['rule'],rule) and r['state']!='retired'
                        for r in self.state['rules'].values()),'Duplicate or conflicting mitigation.')
        require(not any(r['service']==service and patches.overlaps(dict(route=r['path']),rule)
                        for r in self.app.settings.config['rules']),'Conflicts with a custom rule.')
        require(len(self.state['rules'])<512,'Rule history limit reached.')
        key=secrets.token_hex(8)
        p=self.state['policies'].get(service,POLICY)
        trusted=not pending_only and not ai and not custom and p.get('binding')==expected and p['template']==name
        mode='monitor' if trusted and not p['human'] and p['mode'] in ('monitor','block') else 'pending'
        self.state['rules'][key]=dict(id=key,service=service,library='ai' if ai else 'custom-cve' if custom else 'managed',
                 created=now(),version=self.pack['version'],rule=rule,state=mode,binding=expected,
                 test=report,review=ai or {},false_positive=False,author=actor,prior='pending')
        history=self.state['events']
        self.event('Proposed · '+mode,key,actor)
        try:
            self.save()
        except Exception:
            self.state['events']=history
            del self.state['rules'][key]
            raise

    def transition(self,r,mode,actor,reason=''):
        previous=dict(r)
        history=self.state['events']
        r.update(prior=r['state'],state=mode,changed=now())
        self.event(mode,r['id'],actor,reason)
        try:
            self.save()
        except Exception:
            # Do not leave a new block or monitoring assignment in memory after failed persistence.
            if mode=='block' or previous['state']=='pending':
                r.clear()
                r.update(previous)
                self.state['events']=history
            raise
        self.tallies.pop(r['id'],None)

    async def promote(self,r,actor,automatic=False):
        service=r['service']
        item=self.services()[service]
        state=self.state
        p=state['policies'].get(service,POLICY)
        stat=self.tallies.get(r['id'],{})
        require(r['state']=='monitor' and not state['suspend'] and not r['false_positive'] and
                item.server and binding(item)==r['binding'],'Review a running service in monitoring first.')
        if automatic:
            require(not r.get('hold') and not p['human'] and p['mode']=='block' and r['library']=='managed' and
                    p['template']==r['rule']['name'] and p.get('binding')==r['binding'] and
                    r['rule']==self.template(p['template']) and r['version']==self.pack['version'],
                    'Automatic approval requires a trusted, preauthorized service template.')
        require(p['start']<=time.gmtime().tm_hour<p['end'],'Outside the UTC maintenance window.')
        require(stat.get('samples',0)>=p['samples'] and now()-stat['start']>=3600*p['hours'] and not stat['slow']
                and not stat['hits'],'Collect a clean observation window. Review every shadow hit before promotion.')
        if r['rule'].get('kind')=='manual-cve':
            require(r['rule']['source']==await asyncio.to_thread(feeds.mitigation_record,self.folder,r['rule']['cve']),
                    'The source record changed. Retire this check and review the advisory again.')
        pool=self.pool_for(service)
        result=await self.validate_rule(r['rule'],service)
        require(result['native'] and r['test'].get('native')==result['native'],
                'Independent native controls are missing or changed. Repeat the proposal.')
        await asyncio.wait_for(item.probe(),8)
        require(self.services().get(service) is item and item.server and binding(item)==r['binding']
                and state['policies'].get(service,POLICY)==p and not state['suspend']
                and self.tallies.get(r['id']) is stat and not stat['hits'] and not stat['slow']
                and not r['false_positive'] and r['state']=='monitor'
                and self.pool_for(service) is pool and result['digest']==r['test']['digest'],'Review changed. Repeat validation.')
        r.update(test=result,baseline=item.origin_ms,samples=stat['samples'])
        self.transition(r,'block',actor)

    async def supervise(self):
        for r in list(self.state['rules'].values()):
            try:
                p=self.state['policies'].get(r['service'],POLICY)
                item=self.services().get(r['service'])
                if r['state']=='block' and item and item.server:
                    fault=None
                    try:
                        await asyncio.wait_for(item.probe(),8)
                        if item.origin_ms>max(3*r['baseline'],r['baseline']+100):
                            fault='Origin latency increased'
                    except Exception:
                        fault='Origin check failed'
                    if self.tallies.get(r['id'],{}).get('slow'):
                        fault='Inspection latency exceeded limit'
                    if r['state']=='block' and fault:
                        r['hold']=True
                        self.transition(r,'monitor','scheduler',fault)
                elif r['state']=='monitor' and p['mode']=='block' and not p['human']:
                    await self.promote(r,'scheduler',True)
            except Invalid:
                continue
            except Exception:
                self.event('Promotion withheld',r['id'],reason='Check the origin and independent test worker.')
                self.save()

    def provider(self,model,prompt,config,token):
        payload=dict(model=model,messages=[dict(role='user',content=prompt)],temperature=0,
                     max_tokens=120,response_format=dict(type='json_object'))
        if config['provider']=='openai':
            del payload['max_tokens']
            payload['max_completion_tokens']=512
            if model.startswith('gpt-5'):
                del payload['temperature']
            if model in ('gpt-5.4','gpt-5.4-mini'):
                payload['reasoning_effort']='none'
        if config['provider']=='local':
            if isinstance(prompt,advisory_drafts.ChoicePrompt):
                payload['response_format']=prompt.format_spec()
            connection=http.client.HTTPConnection('127.0.0.1',11434,timeout=60)
            try:
                connection.request('POST','/v1/chat/completions',json.dumps(payload),{'Content-Type':'application/json'})
                reply=connection.getresponse()
                require(reply.status==200,'Local provider unavailable.')
                result=json.loads(reply.read(65536))
                usage=result.get('usage')
                answer=result['choices'][0]['message']['content']
            finally:
                connection.close()
        else:
            answer,usage=post(EXTERNAL[config['provider']],payload,token,usage=True)
        return answer,usage

    async def model_call(self,cfg,model,prompt):
        state=self.state
        require(state['ai'] is cfg and cfg['enabled'] and not state['suspend'],'Enable and save the provider first.')
        month=time.strftime('%Y-%m',time.gmtime())
        use=state['spend'].setdefault(month,dict(reserved=0,calls=0))
        require(use['calls']<1000 and (cfg['provider']=='local' or use['reserved']+cfg['price']<=cfg['budget']),'Monthly model allowance exhausted.')
        rates=state['rates']
        use['reserved']+=cfg['price']
        use['calls']+=1
        self.save()
        try:
            result=await asyncio.to_thread(self.provider,model,prompt,cfg,state['token'])
            if isinstance(result,tuple):
                answer,usage=result
                if isinstance(usage,dict):
                    counts=[usage.get(k) for k in ('prompt_tokens','completion_tokens')]
                    if all(type(v) is int and 0<=v<=10**9 for v in counts):
                        for k,v in zip(('input','output'),counts):
                            use[k]=use.get(k,0)+v
                        if cfg['provider']!='local' and all(rates):
                            use['unit_cost']=use.get('unit_cost',0)+sum(x*y for x,y in zip(counts,rates))
                            use['priced']=use.get('priced',0)+1
                result=json.loads(answer,object_pairs_hook=_unique)
            require(isinstance(result,dict))
        except Exception:
            use['failed']=use.get('failed',0)+1
            raise Invalid('Model call failed. Check credentials, model names, connectivity and JSON support.') from None
        finally:
            self.save()
        require(state['ai'] is cfg and not state['suspend'],'AI configuration changed.')
        return result

    async def test_provider(self):
        cfg=self.state['ai']
        for model in (cfg['model'],cfg['reviewer']):
            try:
                result=await self.model_call(cfg,model,'Return only the JSON object {"ok":true}.')
                require(result=={'ok':True} and result['ok'] is True,'Model failed the structured reply test.')
            except Invalid as exc:
                if self.state['ai'] is cfg:
                    self.state['provider_check']=dict(at=now(),ok=False,model=model,reason=str(exc))
                    self.save()
                raise
        self.state['provider_check']=dict(at=now(),ok=True)


    async def generate(self,service,name,actor):
        cfg=self.state['ai']
        require(cfg['enabled'] and not self.state['suspend'],'Enable AI explicitly first.')
        rule=self.template(name)
        require(service in self.services(),'Select an HTTPS service.')
        expected=binding(self.services()[service])
        # Model input is restricted to signed metadata and typed public risk signals.
        evidence=next((r for r in self.assessment() if r['service']==service and r['cve']==rule['cve']
                       and r['status']=='affected'),None)
        signals={}
        if evidence:
            signals={k:evidence[k] for k in ('score','epss','kev') if type(evidence[k]) in (float,int,bool)}
        public=json.dumps(dict(rule,risk_signals=signals),sort_keys=True,allow_nan=False)
        def unchanged():
            require(self.state['ai'] is cfg and cfg['enabled'] and not self.state['suspend']
                    and service in self.services() and binding(self.services()[service])==expected,'AI configuration changed.')
        async def call(model,text):
            unchanged()
            answer=await self.model_call(cfg,model,text)
            unchanged()
            return answer
        proposal=await call(cfg['model'],'Draft an HTTP access restriction for this public mitigation. Return only JSON with template equal to name and method GET, POST or ANY. Preserve any fixed method in the template. '+public)
        require(set(proposal)=={'template','method'} and proposal['template']==name and
                proposal['method'] in ('GET','POST','ANY') and rule['method'] in ('ANY',proposal['method']),'Model output rejected.')
        vote=await call(cfg['reviewer'],'Independently assess whether the proposed restriction matches the mitigation. Reject unsafe or overly broad rules. Return JSON with only approve (boolean). '+public+' '+json.dumps(proposal))
        require(set(vote)=={'approve'} and vote['approve'] is True,'Independent model review withheld.')
        await self.propose(service,name,actor,dict(**proposal,model=cfg['model'],reviewer=cfg['reviewer'],signals=signals))

    async def job(self,name):
        if name=='signatures':
            await self.app.firewall.request('discover',{},'scheduler',self.app.listeners)
            require(patches.load_pack()==self.pack,'Pack changed. Review the gateway release.')
        elif name=='regression':
            fw=self.app.firewall
            async with fw.lock:
                pools=await fw.build(fw.state['current'])
                try:
                    await fw.regression(pools,[(n,s.c['host']) for n,s in self.services().items()])
                finally:
                    await fw.retire(pools)
        elif name=='ai':
            for f in self.assessment():
                if (f['status']=='affected' and f['template'] and not f['mode']
                        and not self.deployed(f['service'],f['template'])):
                    await self.generate(f['service'],f['template'],'scheduler')
                    return
        else:
            loop=asyncio.get_running_loop()
            def publish(text):
                if self.state['jobs'][name]['running']:
                    self.progress[name]=text
            for source in (['cve','nvd'] if name=='reconcile' else [name]):
                def report(value,source=source):
                    text=f'{value:,} records processed' if type(value) is int else str(value)
                    loop.call_soon_threadsafe(publish,source.upper()+' · '+text)
                publish(source.upper()+' · Connecting')
                await asyncio.to_thread(feeds.sync,self.folder,source,name=='reconcile',report)
                self.sources=await asyncio.to_thread(feeds.inspect_db,self.folder)
                if source=='drop':
                    self.reputation.index,self.reputation.stamp=await asyncio.to_thread(network_reload,self.folder)
                    continue
                if source=='kev':
                    changes=await asyncio.to_thread(feeds.kev_window,self.folder)
                    prior=max((e['seq'] for e in self.kev_events),default=0)
                    count=sum(e['seq']>prior for e in changes)
                    self.kev_events=changes
                    if count:
                        self.event('KEV changes',str(count),reason='Review KEV monitoring and service findings.')
                if source in ('cve','kev'):
                    self.recent=await asyncio.to_thread(feeds.recent,self.folder)
                publish(source.upper()+' · Matching service inventory')
                await self.correlate()
            if name=='reconcile':
                publish('Verifying database integrity and counts')
                await asyncio.to_thread(feeds.verify_db,self.folder)
            if name in ('cve','kev','osv','ghsa','reconcile'):
                await self.stage_gaps()
                ai=self.state['jobs']['ai']
                if (name=='kev' and count and not ai['paused'] and self.state['ai']['enabled']
                        and not self.state['suspend'] and any(r['kev'] and r['status']=='affected'
                        and r['template'] and not r['mode'] for r in self.assessment())):
                    ai['due']=min(ai['due'],now())
                    self.wake.set()

    def deployed(self,service,template):
        # A rejected or retired template stays suppressed for this binding until a human reopens it.
        if service not in self.services():
            return False
        current=binding(self.services()[service])
        return any(r['service']==service and r['rule']['name']==template and r['binding']==current
                   for r in self.state['rules'].values())

    async def stage_gaps(self):
        if self.state['suspend']:
            return
        for service,asset in list(self.active_assets().items()):
            p=self.state['policies'].get(service,POLICY)
            approved=p.get('binding')==asset['binding'] and p['mode']!='manual'
            for t in self.pack['rules']:
                authorized=approved and p['template']==t['name']
                if not (authorized or asset.get('stage')) or not t['cve'] or not self.validated(t['name']):
                    continue
                if self.active_assets().get(service)!=asset or self.deployed(service,t['name']):
                    continue
                if any(f['service']==service and f['cve']==t['cve'] and f['status']=='affected' for f in self.findings):
                    try:
                        await self.propose(service,t['name'],'scheduler',pending_only=not authorized)
                    except Invalid:
                        self.event('Staging withheld',service,reason='Check existing rules and service binding.')

    async def run(self,name):
        job=self.state['jobs'][name]
        if name=='drop' and (job.get('started') or 0)>now()-3600:
            job['due']=job['started']+3600
            self.save()
            return
        job.update(running=True,started=now())
        self.save()
        try:
            await self.job(name)
        except asyncio.CancelledError:
            job['due']=now()
            raise
        except Exception as exc:
            reason=str(exc)[:160] if isinstance(exc,Invalid) else type(exc).__name__+' · Check source access, provider or storage.'
            job.update(error=reason,failures=job['failures']+1,due=now()+min(job['interval'],900))
            self.event('Failed',name,reason=reason)
        else:
            job.update(error='',last=now(),due=now()+job['interval'],failures=0)
            self.event('Completed',name)
        finally:
            self.progress.pop(name,None)
            job.update(running=False,finished=now())
            self.save()

    async def loop(self):
        try:
            await self.correlate()
            await self.stage_gaps()
        except (OSError,ValueError,sqlite3.Error):
            self.event('Analysis unavailable','inventory',reason='Check inventory and feed storage.')
        while True:
            self.wake.clear()
            jobs=self.state['jobs']
            eligible=[k for k,j in jobs.items() if not j['paused'] and j['due']<=now()]
            if eligible:
                await self.run(min(eligible,key=lambda k:(
                    0 if k=='kev' and k not in self.recent else 1 if k=='cve' and k not in self.recent else 2,
                    jobs[k]['due'])))
                continue
            try:
                await asyncio.wait_for(self.wake.wait(),10)
            except asyncio.TimeoutError:
                pass

    async def guard(self):
        while True:
            await asyncio.sleep(60)
            await self.supervise()

    async def kev_traffic(self, query):
        require(not self.kev_lock.locked(), 'A catalog comparison is running. Try again shortly.')
        async with self.kev_lock:
            coverage, _ = self.app.ops.coverage()
            checks = self.app.ops.service_checks()
            complete = bool(coverage and coverage['eligible_count'] is not None)
            library = {code: ['OWASP ' + key for key in ids]
                       for code, ids in (coverage or {}).get('references', {}).items()}
            for template in self.pack['rules']:
                if template['cve']:
                    library.setdefault(template['cve'], []).append('Template ' + template['name'])
            active = {}
            for name, check in checks.items():
                if not check['running']:
                    continue
                waf = check['waf'] or {}
                complete = complete and waf.get('within') is not None
                for code in set(check['patch_ids']).union(waf.get('references', {})):
                    block = code in check['patch_blocks'] or (
                        code in waf.get('references', {}) and waf['mode'] == 'block')
                    active.setdefault(code, []).append(dict(service=name, blocking=block))
            return await asyncio.to_thread(feeds.kev_traffic, self.folder, query, library, active, complete, self.kev_cache)

    async def request(self,command,d,actor):
        state=self.state
        require(type(d) is dict)
        if command=='read':
            result=self.view()
            if d.get('traffic') is True:
                result['traffic']=dict(services=[item.status() for item in self.app.listeners.items.values()],
                                       ops=self.app.ops.snapshot())
            return result
        if command=='uploads':
            self.uploads.command(d,actor)
            return self.view()
        if command=='products':
            return dict(rows=await asyncio.to_thread(feeds.products,self.folder,d['term']))
        if command=='network-feed':
            self.reputation.change(d,actor)
            return self.view()
        if command=='lab':
            return await intel_lab.run(self,d,actor)
        if command=='research':
            return advisory_drafts.research(self,d)
        if command=='categories':
            return assessments.categories(self,d)
        if command=='kev-traffic':
            return await self.kev_traffic(d)
        if command=='kev-changes':
            return assessments.kev_page(self,d)
        if command=='assessment':
            return self.priorities(d)
        if command=='analyze':
            await self.correlate()
            await self.stage_gaps()
            self.event('Inventory analysis','all services',actor)
            self.save()
            return self.view()
        if command=='search':
            return dict(rows=await asyncio.to_thread(feeds.search,self.folder,**d))
        if command=='detail':
            return dict(rows=await asyncio.to_thread(feeds.detail,self.folder,**d))
        key=d.get('name','')
        service=d.get('service')
        if service is not None:
            require(service in self.services(),'Choose a configured HTTPS service.')
        if command=='unmapped':
            offset=d.get('offset',0)
            require(key in ('kev','cve') and type(offset) is int and offset>=0)
            rows=self.review_queue().get(key)
            require(rows is not None,'Waiting for the first successful sync with publication dates.')
            return dict(rows=rows[offset:offset+50],total=len(rows))
        if command=='setup':
            selected=d['sources']
            require(isinstance(selected,list) and selected and all(
                isinstance(k,str) and k in (*feeds.SOURCES,'signatures') and k!='drop' for k in selected))
            require(type(d['interval']) is int and d['interval'] in (0,900,3600,21600,86400))
            for k in selected:
                j=state['jobs'][k]
                j.update(paused=False,interval=d['interval'] or PERIOD[k])
                if not j['running']:
                    j.update(due=now())
            key=','.join(selected)
            self.wake.set()
        elif command=='schedule':
            j=state['jobs'][key]
            op=d['op']
            require(op in ('run','retry','pause','resume','save'))
            if key=='ai' and op in ('run','retry','resume'):
                require(state['ai']['enabled'] and not state['suspend'],'Enable the AI provider first.')
            if key=='drop' and op=='save':
                require(type(d['interval']) is int and d['interval']>=3600,'Check DROP at most once per hour.')
            if op=='save':
                require(type(d['interval']) is int and 900<=d['interval']<=2592000,'Use 15 minutes to 30 days.')
                j.update(interval=d['interval'],due=now()+d['interval'])
            else:
                require(not j['running'],'A check is already running.')
                j.update(paused=op=='pause')
                if op in ('run','retry'):
                    j['due']=now()
            self.wake.set()
            key+=' · '+op
        elif command=='inventory':
            exposure=d.get('exposure',self.active_assets().get(service,{}).get('exposure','Unknown'))
            require(exposure in ('Unknown','Private','Internet via firewall'),'Select the intended exposure.')
            asset=dict(exposure=exposure,components=feeds.components(d),application=d['application'],os=d['os'],build=d['build'],
                       product=d['product'],version=d['version'],vendor=d['vendor'],binding=binding(self.services()[service]))
            require(all(type(v) is str and len(v)<=200 for k,v in asset.items() if k!='components'))
            previous=self.active_assets().get(service)
            asset['stage']=d.get('stage',(previous or {}).get('stage',False))
            require(type(asset['stage']) is bool and type(d.get('clear_components',False)) is bool)
            if previous and not d.get('sbom') and not d.get('clear_components',False):
                asset['components'].extend(previous['components'][1:])
            await self.correlate((service,asset))
            self.save()
            await self.stage_gaps()
        elif command=='policy':
            p=d['policy']
            require(set(p)==set(POLICY) and all(type(p[k]) is type(v) for k,v in POLICY.items()))
            require(p['mode'] in ('manual','stage','monitor','block') and 0<=p['start']<p['end']<=24
                    and 100<=p['samples']<=10000000 and 1<=p['hours']<=720,
                    'Use a UTC window, at least 100 requests and 1–720 observation hours.')
            if p['mode']!='manual':
                self.template(p['template'])
            state['policies'][service]=dict(p,binding=binding(self.services()[service]))
        elif command=='provider':
            config=d['config']
            require(set(config)==set(PROVIDER) and all(type(config[k]) is type(v) for k,v in PROVIDER.items()))
            require(config['provider'] in ('local',*EXTERNAL))
            if config['enabled']:
                require(all(re.fullmatch(r'[a-zA-Z0-9_.:/-]{1,96}',config[k]) for k in ('model','reviewer'))
                        and config['model']!=config['reviewer'],'Choose two distinct models.')
                if config['provider']!='local':
                    require(0<config['price']<=config['budget']<=100000,'Set a per-call reserve and monthly cap in cents.')
                else:
                    config['price']=config['budget']=0
            token=d.get('token','')
            if not token and config['provider']==state['ai']['provider']:
                token=state['token']
            require(type(token) is str and len(token)<2048 and
                    (not config['enabled'] or config['provider']=='local' or token),'Provide a key for this provider.')
            rates=d.get('rates',state['rates'] if config['provider']==state['ai']['provider'] else [0,0])
            require(type(rates) is list and len(rates)==2 and all(type(v) is int and 0<=v<=10**7 for v in rates),
                    'Use whole cents per million tokens.')
            auto=d.get('auto',False)
            interval=d.get('interval',state['jobs']['ai']['interval'])
            require(type(auto) is bool and type(interval) is int and 900<=interval<=2592000,
                    'Use a schedule between 15 minutes and 30 days.')
            require(not auto or config['enabled'],'Enable AI before scheduling it.')
            if not token:
                state.pop('credential',None)
            state.update(ai=config,token=token,rates=rates,provider_check=None)
            state['jobs']['ai'].update(paused=not auto,interval=interval,due=now()+interval)
            self.wake.set()
        elif command=='test-provider':
            await self.test_provider()
        elif command in ('build-check','draft-check'):
            await self.build_check(service,d,actor,assist=command=='draft-check')
        elif command=='propose':
            await self.propose(service,key,actor)
        elif command=='generate':
            await self.generate(service,key,actor)
        elif command=='suspend':
            require(type(d['value']) is bool)
            state['suspend']=d['value']
            self.tallies.clear()
            if d['value']:
                state['ai']=dict(state['ai'],enabled=False)
                state['jobs']['ai']['paused']=True
                for row in state['rules'].values():
                    if row['state']=='block':
                        self.transition(row,'monitor',actor,'Emergency suspension')
        elif command=='decision':
            r=state['rules'][key]
            op=d['op']
            if op=='block':
                await self.promote(r,actor)
            elif op in ('monitor','retired','pending','false-positive'):
                if op=='false-positive':
                    r['false_positive']=True
                    op='retired'
                if op=='monitor':
                    if r['state']=='pending' and r['rule'].get('kind')=='manual-cve':
                        revision=await asyncio.to_thread(feeds.mitigation_record,self.folder,r['rule']['cve'])
                        item=self.services().get(r['service'])
                        require(item and r['binding']==binding(item) and r['state']=='pending'
                                and r['rule']['source']==revision and r['test'].get('native')
                                and r['test']['digest']==fingerprint(r['rule']),
                                'Advisory, service or tested rule changed. Retire this proposal and rebuild it.')
                    require(not r['false_positive'] and r['state']!='retired' and not state['suspend'])
                require(r['state']!='retired','Retired rule. Create a new proposal.')
                if op=='monitor' and r['state']=='block':
                    r['hold']=True
                self.transition(r,op,actor)
            else:
                raise Invalid('Unknown review decision.')
        else:
            raise Invalid('Unknown intelligence action.')
        self.event(command,service or key,actor)
        self.save()
        return self.view()
