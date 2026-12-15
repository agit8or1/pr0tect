"""Management-only measurements. No request headers, query strings or bodies."""
from collections import Counter
from pathlib import Path
import shutil
import time


class Operations:
    def __init__(self,app):
        self.app = app
        self.last = None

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

    def snapshot(self):
        rows = self.app.settings.signatures
        result = []
        for e in self.events():
            ids = e.get('ids',[])
            result.append(dict(e,findings=[dict(id=i,category=rows[i]['categories'][0],
                               severity=rows[i]['severity'],cves=rows[i]['cves'],tags=rows[i]['tags'])
                               for i in ids if i in rows and rows[i]['tags']
                               and e.get('crs')==(self.app.firewall.manifest or {}).get('package')]))
        activity = self.app.listeners.activity
        return dict(at=int(time.time()),started=activity.started,hardware=self.hardware(),series=activity.series(),
                    limited=len(activity.events)==activity.events.maxlen,events=result,
                    rules=self.app.firewall.status())

    def catalog(self,settings):
        fw = self.app.firewall
        manifest = fw.manifest or {}
        hits = Counter()
        last = {}
        for event in self.events():
            if event.get('crs')!=manifest.get('package'):
                continue
            for code in event.get('ids',[]):
                hits[code]+=1
                last.setdefault(code,event['time'])
        services = [s.c['name'] for s in self.app.listeners.items.values() if s.server and s.c['kind']=='https']
        policies = fw.state['current']['policies']
        for row in settings['signatures']:
            code = row['id']
            row.update(matches=hits[code] if row['loaded'] else None,last=last.get(code),
                       services=services if row['loaded'] else [],
                       excluded=[k for k,p in policies.items() if p.get('rule')==code])
        settings['manifest'] = {k:v for k,v in manifest.items() if k!='rows'}
        settings['rulesets'] = fw.status()
        return settings
