"""Management-only measurements. No request headers, query strings or bodies."""
from collections import Counter
from pathlib import Path
import json
import os
import tempfile
import shutil
import time

from .inventory import policy_rules
from .profile import Invalid, _shape


class Operations:
    def __init__(self,app):
        self.app = app
        self.last = None
        self.path = None
        self.reviews = []
        self.review_error = ''

    def load(self,folder):
        self.path = folder/'finding-reviews.json'
        try:
            if self.path.is_symlink() or self.path.stat().st_size>4*1024*1024:
                raise ValueError
            records = json.loads(self.path.read_bytes())
            if not isinstance(records,list) or len(records)>200:
                raise ValueError
            for row in records:
                _shape(row,{'event_id','actor','reviewed','decision','time','service','reason','status'},{'crs','ids'})
                if not isinstance(row['event_id'],str) or not isinstance(row.get('ids',[]),list):
                    raise ValueError
            self.reviews = records
        except FileNotFoundError:
            pass
        except (OSError,ValueError,RecursionError):
            self.review_error = 'Review storage unreadable. Restore finding-reviews.json before recording decisions.'

    def review(self,data,actor):
        if self.review_error:
            raise Invalid(self.review_error)
        _shape(data,{'id','previous','decision'})
        choice = data['decision']
        if choice not in ('False positive','Confirmed','Reopened'):
            raise Invalid('Select a review outcome.')
        prior = next((r for r in self.reviews if r['event_id']==data['id']),None)
        if (prior or {}).get('decision')!=data['previous']:
            raise Invalid('Another operator changed this review. Refresh first.')
        if prior is None:
            event = next((e for e in self.events() if e['event_id']==data['id']),None)
            if not event or (not event.get('ids') and not event['reason'].startswith('Custom rule ')):
                raise Invalid('Select a retained WAF or custom rule finding.')
            prior = {k:event[k] for k in ('event_id','time','service','reason','status','ids','crs') if k in event}
        record = dict(prior,decision=choice,actor=actor,reviewed=int(time.time()))
        rows = [record,*[r for r in self.reviews if r['event_id']!=data['id']][:199]]
        with tempfile.TemporaryDirectory(dir=self.path.parent) as temp:
            path = Path(temp)/'reviews'
            with path.open('x') as f:
                os.fchmod(f.fileno(),0o600)
                json.dump(rows,f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path,self.path)
        self.reviews = rows
        return record

    def hardware(self):
        metrics = dict(cpu=None,ram=None,disk=None)
        try:
            disk = shutil.disk_usage(self.app.listeners.folder)
            metrics['disk'] = round(100*disk.used/disk.total,1)
            mem = {s.split(':')[0]:int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines()}
            metrics['ram'] = round(100*(1-mem['MemAvailable']/mem['MemTotal']),1)
            cpu = list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
            total,idle = sum(cpu),sum(cpu[3:5])
            if self.last and total>self.last[0]:
                metrics['cpu'] = round(100*(1-(idle-self.last[1])/(total-self.last[0])),1)
            self.last = total,idle
        except (OSError,ValueError,KeyError,IndexError,ZeroDivisionError):
            pass
        return metrics

    def events(self):
        events = self.app.listeners.activity.events
        while events and events[-1]['time']<time.time()-30*86400:
            events.pop()
        return [e for e in events if e['kind']=='https']

    def inspecting_route(self, item):
        return bool(item.server and item.server.is_serving() and not self.app.customers.paused(item))

    def coverage(self):
        fw = self.app.firewall
        services = [s.c['name'] for s in self.app.listeners.items.values()
                    if s.c['kind']=='https' and self.inspecting_route(s)]
        pools = {name:fw.pools.get(name, fw.pools['']) for name in services or ['']}
        ready = {name:p.manifest for name,p in pools.items() if p.manifest and p.health()['ready']}
        if not ready:
            return None, {}
        assignments = {}
        for name,manifest in ready.items():
            for code in manifest['accepted_ids']:
                if name:
                    assignments.setdefault(code, []).append(name)
                else:
                    assignments.setdefault(code, [])
        # Derive counts from ready workers, including per-service response rules.
        unique = {id(m):m for m in ready.values()}
        rows = list({r['id']:r for m in unique.values() for r in m['rows']
                     if r['id'] in assignments and r['directive']=='SecRule'}.values())
        counts = Counter(t for r in rows for t in set(r['tags']))
        # Union by ID across serving policies. A default pool alone sees no requests.
        eligible: set[str] = set()
        blocking: set[str] = set()
        unknown_level = False
        for manifest in unique.values() if services else ():
            policy = manifest['settings']
            within = policy_rules(manifest)
            if within is None:
                unknown_level = True
                continue
            eligible.update(within)
            if policy['mode']=='block':
                blocking.update(within)
        policy_counts = None if unknown_level else dict(
            within=len(eligible), blocking=len(blocking), monitor_only=len(eligible - blocking))
        return dict(policy=policy_counts, ids=len(assignments), conditions=len(rows), tagged=sum(bool(r['tags']) for r in rows),
                    categories=dict(counts), linked=sum(bool(r['cves']) for r in rows),
                    cves=sorted({c for r in rows for c in r['cves']}),
                    services=services, levels={k:m['settings'].get('level') for k,m in ready.items()},
                    responses=sum(f.startswith('RESPONSE-') for f in (fw.manifest or {}).get('files',[])),
                    unavailable=sorted(set(pools)-set(ready)),
                    files=len({f for m in ready.values() for f in m['loaded'] if f in m['files']})), assignments

    def service_checks(self, uploads=None):
        """Count each worker ID once. PL metadata cannot prove execution."""
        from .intelligence import binding
        intel=self.app.intelligence
        if uploads is None:
            uploads=intel.uploads.status()
        fw=self.app.firewall
        active={}
        for rule in intel.state['rules'].values():
            if rule['state'] in ('block','monitor'):
                active.setdefault(rule['service'],[]).append(rule)
        result={}
        cache={}
        for name,item in intel.services().items():
            running=self.inspecting_route(item)
            pool=fw.pools.get(name,fw.pools[''])
            manifest=pool.manifest
            waf=None
            if running and manifest and pool.health()['ready']:
                if id(manifest) not in cache:
                    ids=set(manifest['accepted_ids'])
                    rows={r['id']:r for r in manifest['rows'] if r['id'] in ids and r['directive']=='SecRule'}
                    tagged=[r for r in rows.values() if r['tags']]
                    removed=set(manifest.get('removed',[]))
                    settings=manifest['settings']
                    level=settings.get('level')
                    levels=Counter(str(r['level']) for r in tagged if r['id'] not in removed)
                    cache[id(manifest)]=dict(ids=len(ids),conditions=len(rows),tagged=len(tagged),
                        removed=sum(r['id'] in removed for r in tagged),levels=dict(levels),
                        within=sum(levels[str(i)] for i in range(1,level+1)) if level in (1,2,3,4) else None,
                        mode=settings['mode'],level=level,response=settings['response'],package=manifest['package'])
                waf=cache[id(manifest)]
            attached=uploads['services'].get(name)
            upload='off' if not attached else ('binding changed' if not attached['attached'] else
                    'stopped' if not running else 'unavailable' if not uploads['ready'] else attached['mode'])
            counts=Counter()
            cves=set()
            detached=0
            for rule in active.get(name,[]):
                if rule['binding']!=binding(item):
                    detached+=1
                elif running and not intel.state['suspend']:
                    counts[rule['library']]+=1
                    counts[rule['state']]+=1
                    cve = rule.get('rule', {}).get('cve') or rule.get('cve')
                    if cve:
                        cves.add(cve)
            custom=sum(r['enabled'] and r['service']==name for r in self.app.settings.config['rules']) if running else 0
            result[name]=dict(custom=custom,waf=waf,running=running,upload=upload,
                upload_mode=attached['mode'] if attached else None,
                patches=dict(counts),patch_cves=len(cves),patch_ids=sorted(cves),detached=detached)
        return result

    @staticmethod
    def scan_inventory(checks: dict, coverage: dict | None) -> dict:
        """Count policy-level HTTP rules separately from service-bound checks."""
        running = [row for row in checks.values() if row['running']]
        policy = (coverage or {}).get('policy')
        waf = policy['within'] if policy else (None if running else 0)
        custom = sum(row['custom'] for row in running)
        patches = sum(row['patches'].get(mode, 0) for row in running for mode in ('block', 'monitor'))
        missing = sum(row['waf'] is None for row in running)
        total = None if waf is None or missing else waf + custom + patches
        return dict(total=total, waf=waf, custom=custom, patches=patches, missing=missing)

    @staticmethod
    def signature_totals(checks: dict, scan: dict, coverage: dict | None, upload_count: int | None) -> dict:
        """Count each shared engine inventory once, preferring blocking over monitoring."""
        running = [check for check in checks.values() if check['running']]
        modes = {check.get('upload') for check in running}
        files = upload_count if modes.intersection(('monitor', 'block')) else 0
        policy = (coverage or {}).get('policy')
        unavailable = scan['total'] is None or files is None or 'unavailable' in modes
        total = blocking = monitoring = None
        if not unavailable:
            total = scan['total'] + files
            blocking = (policy['blocking'] if policy else 0) + scan['custom']
            blocking += sum(check['patches'].get('block', 0) for check in running)
            if 'block' in modes:
                blocking += files
            monitoring = total - blocking
        return dict(total=total, blocking=blocking, monitoring=monitoring, http=scan['total'],
                    malware=files, scanner_missing='unavailable' in modes)

    @staticmethod
    def request_findings(event: dict, rows: dict, package: str | None) -> list[dict]:
        """Attribute one finding per reported ID to the matching CRS catalog."""
        if not package or event.get('crs') != package:
            return []
        findings = []
        for code in dict.fromkeys(event.get('ids', ())):
            row = rows.get(code)
            if not row or row.get('directive') != 'SecRule' or not row.get('tags'):
                continue
            findings.append(dict(id=code, category=row['categories'][0],
                                 evaluation='-BLOCKING-EVALUATION.' in row.get('source', ''),
                                 severity=row['severity'], cves=row['cves'], tags=row['tags']))
        return findings

    def snapshot(self):
        rows = self.app.settings.signatures
        package = (self.app.firewall.manifest or {}).get('package')
        decisions = {r['event_id']:r['decision'] for r in self.reviews}
        result = [dict(e, review=decisions.get(e['event_id']),
                       findings=self.request_findings(e, rows, package)) for e in self.events()]
        activity = self.app.listeners.activity
        uploads = self.app.intelligence.uploads.status()
        checks = self.service_checks(uploads)
        coverage = self.coverage()[0]
        scan = self.scan_inventory(checks, coverage)
        signatures = self.signature_totals(checks, scan, coverage,
                                           uploads['worker']['signatures'] if uploads.get('worker') else None)
        return dict(checks=checks,coverage=coverage,scan=scan,signatures=signatures,
                    at=int(time.time()),started=activity.started,hardware=self.hardware(),series=activity.series(),
                    limited=len(activity.events)==activity.events.maxlen,events=result,
                    rules=self.app.firewall.status(),reviews=self.reviews,review_error=self.review_error)

    def catalog(self,settings):
        fw = self.app.firewall
        manifest = fw.manifest or {}
        instances = {item.instance:name for name,item in self.app.listeners.items.items()
                     if item.c['kind']=='https'}
        scoped = {}
        hits = Counter()
        last = {}
        for event in self.events():
            if not manifest.get('package') or event.get('crs')!=manifest['package']:
                continue
            name = instances.get(event.get('instance'))
            for code in set(event.get('ids',[])):
                if name:
                    record = scoped.setdefault(code,{}).setdefault(name,dict(matches=0,last=event['time']))
                    record['matches'] += 1
                    record['last'] = max(record['last'],event['time'])
                hits[code]+=1
                last[code] = max(last.get(code,0),event['time'])
        policies = fw.state['current']['policies']
        settings['coverage'], assignments = self.coverage()
        for row in settings['signatures']:
            code = row['id']
            row['loaded'] = code in assignments
            row.update(matches=hits[code] if row['loaded'] else None,last=last.get(code),
                       by_service=scoped.get(code,{}),services=assignments.get(code,[]),
                       excluded=[k for k,p in policies.items() if p.get('rule')==code])
        if settings['coverage']:
            # Keep detail off the polling endpoint. Removed IDs can differ by worker.
            settings['coverage']['removals'] = {
                name:fw.pools.get(name,fw.pools['']).manifest.get('removed',[])
                for name in settings['coverage']['levels']}
        settings['manifest'] = {k:v for k,v in manifest.items() if k!='rows'}
        settings['rulesets'] = fw.status()
        return settings
