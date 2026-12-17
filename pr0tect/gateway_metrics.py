"""Management-only measurements. No request headers, query strings or bodies."""
from collections import Counter
from pathlib import Path
import json
import os
import tempfile
import shutil
import sqlite3
from contextlib import closing
import time

from .inventory import policy_rules
from .profile import Invalid, _shape


class Operations:
    def __init__(self,app):
        self.app = app
        self.last = None
        self._feed_cache = None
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
        for manifest in unique.values():
            policy = manifest['settings']
            within = policy_rules(manifest)
            if within is None:
                unknown_level = True
                continue
            eligible.update(within)
            if policy['mode']=='block':
                blocking.update(within)
        policy_counts = None if services and unknown_level else dict(
            within=len(eligible) if services else 0, blocking=len(blocking) if services else 0,
            monitor_only=len(eligible - blocking) if services else 0)
        references = {}
        for row in rows:
            if row['id'] in eligible:
                for cve in row['cves']:
                    references.setdefault(cve, []).append(row['id'])
        return dict(eligible_count=None if unknown_level or len(ready) != len(pools) else len(eligible), references=references,
                    policy=policy_counts, ids=len(assignments), conditions=len(rows), tagged=sum(bool(r['tags']) for r in rows),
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
                    allowed = {str(i) for i in range(1, level + 1)} if level in (1, 2, 3, 4) else set()
                    levels=Counter(str(r['level']) for r in tagged if r['id'] not in removed)
                    references = {}
                    for row in tagged:
                        if row['id'] in removed or row['level'] not in allowed:
                            continue
                        for cve in row.get('cves', ()):
                            references.setdefault(cve, []).append(row['id'])
                    cache[id(manifest)]=dict(references=references,ids=len(ids),conditions=len(rows),tagged=len(tagged),
                        removed=sum(r['id'] in removed for r in tagged),levels=dict(levels),
                        within=sum(levels[str(i)] for i in range(1,level+1)) if level in (1,2,3,4) else None,
                        mode=settings['mode'],level=level,response=settings['response'],package=manifest['package'])
                waf=cache[id(manifest)]
            attached=uploads['services'].get(name)
            upload='off' if not attached else ('binding changed' if not attached['attached'] else
                    'stopped' if not running else 'unavailable' if not uploads['ready'] else attached['mode'])
            counts=Counter()
            cves=set()
            patch_blocks=set()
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
                        if rule['state'] == 'block':
                            patch_blocks.add(cve)
            custom=sum(r['enabled'] and r['service']==name for r in self.app.settings.config['rules']) if running else 0
            result[name]=dict(custom=custom,waf=waf,running=running,upload=upload,
                upload_mode=attached['mode'] if attached else None,
                patches=dict(counts),patch_cves=len(cves),patch_ids=sorted(cves),patch_blocks=sorted(patch_blocks),detached=detached)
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

    def feed_matches(self, codes):
        """Read only indexed IDs, with no lock wait on the gateway event loop."""
        intel = self.app.intelligence
        source = intel.sources.get('cve')
        if source is None:
            return None
        if not codes:
            return []
        path = intel.folder / 'feeds.sqlite'
        key = (path, source, frozenset(codes))
        if self._feed_cache and self._feed_cache[0] == key:
            return self._feed_cache[1]
        try:
            with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=0)) as db:
                db.row_factory = sqlite3.Row
                db.execute('BEGIN')
                row = db.execute("SELECT * FROM sync WHERE source='cve'").fetchone()
                if not row or dict(row) != source:
                    return None
                found = []
                ids = sorted(codes)
                for i in range(0, len(ids), 400):
                    batch = ids[i:i+400]
                    marks = ','.join('?' for _ in batch)
                    query = "SELECT id FROM records WHERE source='cve' AND id IN (" + marks + ")"
                    found.extend(r[0] for r in db.execute(query, batch))
        except (sqlite3.Error, OSError):
            return None
        self._feed_cache = key, sorted(found)
        return self._feed_cache[1]

    def traffic_cves(self, checks, catalog=None):
        """Distinct named references across running routes, before request conditions."""
        named, blocking = set(), set()
        missing = 0
        for row in checks.values():
            if not row['running']:
                continue
            named.update(row['patch_ids'])
            blocking.update(row['patch_blocks'])
            waf = row['waf']
            if not waf or waf['within'] is None:
                missing += 1
                continue
            named.update(waf['references'])
            if waf['mode'] == 'block':
                blocking.update(waf['references'])
        matched = self.feed_matches(named.union(catalog or ()))
        linked = None if matched is None else sorted(named.intersection(matched))
        known = None if linked is None or missing else len(linked)
        blocked = None if known is None else len(blocking.intersection(linked))
        result = dict(named=sorted(named), linked=linked, missing=missing, count=known,
                      blocking=blocked, monitoring=None if known is None else known - blocked)
        if catalog is not None:
            result['catalog'] = dict(codes=sorted(catalog), in_feed=(
                None if matched is None else sorted(catalog.intersection(matched))))
        return result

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
        templates = {r['cve'] for r in self.app.intelligence.pack['rules'] if r['cve']}
        catalog = templates.union((coverage or {}).get('references', {}))
        traffic = self.traffic_cves(checks, catalog)
        return dict(checks=checks,coverage=coverage,scan=scan,signatures=signatures,
                    traffic_cves=traffic,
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
