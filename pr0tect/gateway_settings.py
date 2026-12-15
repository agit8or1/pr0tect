"""Private gateway configuration. Outbound integrations use aggregate data only."""
import asyncio
from collections import Counter, deque
import copy
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import tempfile
import time
from urllib.parse import unquote_to_bytes, urlsplit

from .profile import Invalid, _shape, _unique, identifier


def require(ok, reason='Check the settings and try again.'):
    if not ok:
        raise Invalid(reason)


def catalog(root):
    rules = {}
    for path in sorted((root/'usr/share/modsecurity-crs/rules').glob('REQUEST-*.conf')):
        text = '\n'.join(line for line in path.read_text().splitlines() if not line.lstrip().startswith('#'))
        for line in text.replace('\\\n',' ').splitlines():
            if not re.match(r'^\s*SecRule\s',line):
                continue
            code = re.search(r"""\bid:\s*['"]?(\d+)""",line)
            msg = re.search(r"""\bmsg:\s*(['"])(.*?)\1""",line)
            tags = sorted(set(re.findall(r"""\btag:\s*['"]?attack-([\w-]+)""",line.lower())))
            if code and msg and tags:
                level = re.search(r'paranoia-level/(\d+)',line)
                # Use metadata only. Patterns and comments do not establish CVE coverage.
                metadata = [msg[2], *re.findall(r"""\b(?:tag|ref):\s*['"]?([^'",]+)""",line)]
                cves = sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,}\b',' '.join(metadata).upper())))
                rules[code[1]] = dict(id=code[1],label=msg[2][:150],level=level[1] if level else '—',
                                     rce='rce' in tags,tags=tags,cves=cves,source=path.name)
    return rules


def endpoint(url):
    require(isinstance(url,str) and len(url)<=2048 and re.fullmatch(r'https://[!-~]+',url)
            and '\\' not in url and '#' not in url, 'Use a public HTTPS webhook URL.')
    parsed = urlsplit(url)
    require(re.fullmatch(r'[a-zA-Z0-9.-]+',parsed.netloc) and '.' in parsed.netloc,
            'Use a public HTTPS host without credentials or a port.')
    return parsed


def post(url, payload, token=''):
    dest = endpoint(url)
    records = socket.getaddrinfo(dest.hostname,443,socket.AF_INET,socket.SOCK_STREAM)
    addresses = [ipaddress.IPv4Address(r[4][0]) for r in records]
    require(addresses and all(a.is_global and not a.is_multicast for a in addresses))
    conn = http.client.HTTPSConnection(dest.hostname,timeout=5,context=ssl.create_default_context())
    conn._create_connection = lambda *a,**kw: socket.create_connection((str(addresses[0]),443),timeout=5)
    try:
        headers = {'Content-Type':'application/json'}
        if token:
            headers['Authorization'] = 'Bearer '+token
        conn.request('POST',(dest.path or '/')+('?' + dest.query if dest.query else ''),
                     json.dumps(payload).encode(),headers)
        response = conn.getresponse()
        require(200 <= response.status < 300)
        if token:
            raw = response.read(65537)
            require(len(raw)<=65536)
            answer = json.loads(raw)['choices'][0]['message']['content']
            require(isinstance(answer,str) and answer.strip() and token not in answer)
            return answer[:3000]
    finally:
        conn.close()


class Settings:
    def __init__(self, folder):
        self.path = folder/'settings.v1'
        self.config = dict(revision=0, model='gpt-4o-mini', token='', ai=False, webhook='', alerts=False,
                           threshold=10, cooldown=15, rules=[], baseline=None, additions={}, created=[])
        if self.path.exists():
            require(not self.path.is_symlink() and self.path.stat().st_mode & 0o077 == 0)
            saved = json.loads(self.path.read_bytes(),object_pairs_hook=_unique)
            _shape(saved,set(self.config))
            self.config = saved
        self.signatures = {}
        self.hits = Counter()
        self.recent = deque(maxlen=1000)
        self.last = self.ai_last = float('-inf')
        self.delivery = 'No deliveries this run'
        self.task = None
        self.busy = False

    def save(self, cfg):
        cfg['revision'] += 1
        with tempfile.TemporaryDirectory(dir=self.path.parent) as tmp:
            path = Path(tmp)/'settings'
            with path.open('x') as f:
                os.fchmod(f.fileno(),0o600)
                json.dump(cfg,f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path,self.path)
        self.config = cfg

    def load_catalog(self, root=Path('/')):
        self.signatures = catalog(root)
        if not self.signatures:
            return
        cfg = copy.deepcopy(self.config)
        current = sorted(self.signatures)
        if cfg['baseline'] == current:
            return
        if cfg['baseline'] is not None:
            for code in set(current)-set(cfg['baseline']):
                cfg['additions'][code] = int(time.time())
        cfg['baseline'] = current
        cfg['additions'] = {k:v for k,v in cfg['additions'].items() if k in self.signatures}
        self.save(cfg)

    def stats(self):
        since = time.time()-7*86400
        c = self.config
        return dict(total=len(self.signatures),rce=sum(r['rce'] for r in self.signatures.values()),
                    categories=dict(Counter(t for r in self.signatures.values() for t in r['tags'])),
                    cves=len({cve for r in self.signatures.values() for cve in r['cves']}),
                    linked=sum(bool(r['cves']) for r in self.signatures.values()),
                    injection=sum(any(t in ('injection-php','injection-nodejs') for t in r['tags'])
                                  for r in self.signatures.values()),
                    new=sum(t>=since for t in c['additions'].values()),
                    created=sum(t>=since for t in c['created']),custom=len(c['rules']),
                    enabled=sum(r['enabled'] for r in c['rules']),hits=sum(self.hits.values()),
                    delivery=self.delivery,alerts=c['alerts'])

    def public(self):
        c = self.config
        return dict(revision=c['revision'],model=c['model'],ai=c['ai'],has_key=bool(c['token']),
                    alerts=c['alerts'],has_hook=bool(c['webhook']),threshold=c['threshold'],cooldown=c['cooldown'],
                    delivery=self.delivery,rules=[dict(r,hits=self.hits[r['id']]) for r in c['rules']],
                    signatures=[dict(r,added=c['additions'].get(k)) for k,r in self.signatures.items()])

    def match(self, service, head):
        path = unquote_to_bytes(head.target.partition(b'?')[0])
        for rule in self.config['rules']:
            if (rule['enabled'] and rule['service']==service and path==rule['path'].encode()
                    and rule['method'] in ('ANY',head.method.decode('ascii'))):
                self.hits[rule['id']] += 1
                return rule['id']

    def blocked(self):
        c = self.config
        if not c['alerts']:
            return
        now = time.monotonic()
        while self.recent and self.recent[0] <= now-60:
            self.recent.popleft()
        self.recent.append(now)
        if (len(self.recent)>=c['threshold'] and now-self.last>=60*c['cooldown']
                and (self.task is None or self.task.done())):
            self.last = now
            self.task = asyncio.create_task(self.deliver(c['webhook'],len(self.recent)))

    async def deliver(self, hook, count):
        try:
            await asyncio.wait_for(asyncio.to_thread(post,hook,dict(event='pr0tect.blocks',seconds=60,count=count)),7)
            self.delivery = 'Sent'
        except Exception:
            self.delivery = 'Failed'
        self.delivery += ' · '+time.strftime('%H:%M UTC',time.gmtime())

    async def change(self, action, d, routes):
        if action == 'read':
            _shape(d,set())
            return self.public()
        c = copy.deepcopy(self.config)
        require(isinstance(d,dict) and type(d.get('revision')) is int and d['revision']==c['revision'],
                'Settings changed. Reload first.')
        if action in ('analyze','test'):
            _shape(d,{'revision'})
            require(not self.busy,'An integration request is in progress.')
            if action=='analyze':
                require(c['ai'] and time.monotonic()-self.ai_last>=30,'Enable AI first. Wait 30 seconds between requests.')
                self.ai_last = time.monotonic()
                totals = Counter()
                for hour in routes.activity.summary()['hours']:
                    totals.update({k:v for k,v in hour.items() if k in ('blocked','waf','forwarded','errors')})
                payload = dict(model=c['model'],max_completion_tokens=400,
                    messages=[dict(role='user',content='Briefly review these combined gateway counts for 24 hourly buckets. WAF is included in blocks. Give defensive operator advice only. '+json.dumps(totals))])
                call = (post,'https://api.openai.com/v1/chat/completions',payload,c['token'])
            else:
                require(c['alerts'],'Enable and save alerting first.')
                call = (post,c['webhook'],dict(event='pr0tect.test'))
            self.busy = True
            try:
                text = await asyncio.wait_for(asyncio.to_thread(*call),7)
                return dict(message=text or 'Test webhook accepted.')
            except Exception:
                raise Invalid('Integration request failed. Check credentials, endpoint and connectivity.') from None
            finally:
                self.busy = False
        if action=='ai':
            _shape(d,{'revision','enabled','secret','model','clear'})
            require(isinstance(d['model'],str) and re.fullmatch(r'[a-zA-Z0-9._:-]{1,100}',d['model']))
            require(isinstance(d['secret'],str) and re.fullmatch(r'[!-~]{0,512}',d['secret']))
            require(type(d['enabled']) is bool and type(d['clear']) is bool)
            c.update(ai=d['enabled'],model=d['model'],token='' if d['clear'] else d['secret'] or c['token'])
            require(not c['ai'] or c['token'],'Enter an API key or turn AI off.')
        elif action=='alerts':
            _shape(d,{'revision','enabled','secret','threshold','cooldown','clear'})
            require(type(d['enabled']) is bool and type(d['clear']) is bool and isinstance(d['secret'],str))
            require(type(d['threshold']) is int and 1<=d['threshold']<=1000 and
                    type(d['cooldown']) is int and 1<=d['cooldown']<=1440)
            hook = '' if d['clear'] else d['secret'] or c['webhook']
            if hook:
                endpoint(hook)
            require(not d['enabled'] or hook,'Enter a webhook URL or turn alerts off.')
            c.update(alerts=d['enabled'],webhook=hook,threshold=d['threshold'],cooldown=d['cooldown'])
        elif action=='create':
            _shape(d,{'revision','service','method','path','name'})
            item = routes.items.get(identifier(d['service']))
            require(item and item.c['kind']=='https','Choose an HTTPS service.')
            require(isinstance(d['name'],str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}',d['name']))
            require(d['method'] in ('ANY','GET','HEAD','POST','OPTIONS','PUT','PATCH','DELETE'))
            require(isinstance(d['path'],str) and re.fullmatch(r'/[A-Za-z0-9._~/-]{0,255}',d['path'])
                    and '//' not in d['path'] and not {'.','..'}.intersection(d['path'].split('/')),
                    'Use a literal path beginning with / and no query string.')
            require(len(c['rules'])<128 and all(r['name']!=d['name'] for r in c['rules']),
                    'Choose a unique rule name. Maximum 128 rules.')
            now = int(time.time())
            c['created'] = [x for x in c['created'] if x>=now-604800]
            require(len(c['created'])<4096,'Weekly rule creation limit reached.')
            c['created'].append(now)
            c['rules'].append(dict(id=secrets.token_hex(12),name=d['name'],service=d['service'],
                                   method=d['method'],path=d['path'],created=now,enabled=False))
        elif action in ('toggle','delete'):
            _shape(d,{'revision','id'})
            r = next((r for r in c['rules'] if r['id']==d['id']),None)
            require(r,'Rule no longer exists.')
            if action=='delete':
                require(not r['enabled'],'Disable the rule first.')
                c['rules'].remove(r)
            else:
                r['enabled'] = not r['enabled']
        else:
            raise Invalid('Unknown setting.')
        self.save(c)
        if action=='alerts':
            self.recent.clear()
            self.last = float('-inf')
        return self.public()
