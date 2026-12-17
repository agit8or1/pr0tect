"""Signed path mitigations and manual CVE checks. No executable rule text or model-supplied expressions."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .coverage import fingerprint
from .profile import Invalid, _unique
from .intel_feeds import require

PUBLIC = 'b67eae718ad611428ca6324fe027bb3c7ed0c6c4138c2c7a32dee06dcbab5984'


GROUP_KEY = '7610a10b572006acf5bb0e21f691d96d748bad1634983845d14b8d53ba029019'


ADVISORY_KEY = 'c1fc02d391f13ba0753e65b61533d4901d6b625818bcefa08aedf082ec87d545'


def read_pack(raw, *, groups=False, advisories=False):
    require(not (groups and advisories))
    key = ADVISORY_KEY if advisories else GROUP_KEY if groups else PUBLIC
    data=json.loads(raw,object_pairs_hook=_unique)
    body=data['payload']
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(data['signature']),json.dumps(body,sort_keys=True,separators=(',',':')).encode())
    except (ValueError,InvalidSignature):
        raise Invalid('Managed pack signature rejected.') from None
    require(type(body['version']) is int and body['version']>0 and 0<len(body['rules'])<=128)
    if groups:
        require(body['version']==2,'Unrecognized group pack.')
    seen=set()
    for rule in body['rules']:
        require(re.fullmatch('[a-z][a-z0-9-]{1,60}',rule['name']) and rule['name'] not in seen)
        if advisories:
            routes = paths(rule)
            require(body['version']==3 and rule['prefix'] is False and rule['source'].startswith('https://')
                    and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', rule['cve'])
                    and 1<=len(routes)<=8 and len(set(routes))==len(routes))
            for route in routes:
                require(re.fullmatch(r'/[A-Za-z0-9.!_/-]{2,120}',route)
                        and not any(part in ('','.','..') for part in route[1:].split('/')))
        elif groups:
            require(not rule['prefix'] and rule['method']=='ANY' and re.fullmatch(r'CVE-\d{4}-\d{4,}',rule['cve']))
            validate_group(rule)
        else:
            require('additional' not in rule and re.fullmatch(r'/[a-zA-Z0-9._/-]{2,120}',rule['route']))
        require('..' not in rule['route']
                and rule['method'] in ('GET','POST','ANY') and type(rule['prefix']) is bool)
        seen.add(rule['name'])
    return body


def paths(rule):
    return (rule['route'],*rule.get('additional',()))


def validate_group(rule):
    routes=paths(rule)
    require(isinstance(rule['additional'],list) and 2<=len(routes)<=8 and len(set(routes))==len(routes))
    for route in routes:
        require(re.fullmatch(r'/[a-zA-Z0-9.:_/-]{2,120}',route.replace('/{user}/','/user/'))
                and route.count('{user}')<=1 and not any(v in ('','.','..') for v in route[1:].split('/')))


def path_match(target,path,prefix=False):
    if '/{user}/' in target:
        left,right=target.split('{user}')
        if not path.startswith(left) or not path.endswith(right):
            return False
        user=path[len(left):-len(right)]
        return bool(user) and '/' not in user
    return path==target or (prefix and path.startswith(target+'/'))


def overlaps(a,b):
    for x in paths(a):
        for y in paths(b):
            if path_match(x,y,a.get('prefix')) or path_match(y,x,b.get('prefix')):
                return True
    return False


def matches(rule,path,method):
    if rule['method'] not in ('ANY',method):
        return False
    if 'additional' not in rule:
        return path_match(rule['route'],path,rule['prefix'])
    return any(path_match(target,path) for target in paths(rule))


def exercise(rule,worker=None):
    """Exercise the same matcher in a disposable process with no gateway state."""
    from .validation import benchmark
    target=rule['route']
    method=rule['method'] if rule['method']!='ANY' else 'GET'
    checks=[('/',False),('/settings',False),('/health',False)]
    for pattern in paths(rule):
        sample=pattern.replace('{user}','demo')
        checks.append((sample,True))
        for adjacent,expected in ((sample+'/item',rule['prefix']),(sample+'-public',False)):
            # A second literal in this proposal may be the usual benign control.
            while adjacent in paths(rule):
                adjacent+='x'
            checks.append((adjacent,expected))
        if '{user}' in pattern:
            checks.append((pattern.replace('{user}','two/parts'),False))
        if ':' in pattern:
            checks.append((pattern.split(':')[0]+'ordinary',False))
    families={'account':('/account/profile','/account/preferences'),
              'application':('/api/status','/api/catalog'),
              'static':('/assets/site.css','/images/logo.png')}
    for name in rule.get('controls',[]):
        require(name in families,'Unknown fixture family')
        checks.extend((path,False) for path in families[name])
    samples=[]
    for path,expected in checks:
        actual=matches(rule,path,method)
        samples.append(dict(path=path,method=method,expected=expected,matched=actual))
        require(actual==expected,'Matcher fixture failed at '+path)
    start=time.perf_counter_ns()
    for _ in range(1000):
        for path,_ in checks:
            matches(rule,path,method)
    elapsed=(time.perf_counter_ns()-start)/(1000*len(checks))
    limits=benchmark(dict(route=target,methods=[]))
    require(elapsed<100000 and limits['worst_batch_ns']<=limits['max_ns'],'Rule latency exceeded budget')
    native=native_check(rule,checks,method,worker) if worker or Path('/var/lib/dpkg/info/modsecurity-crs.list').exists() else None
    return dict(native=native,controls=len(checks),fixtures=samples,positive=sum(v for p,v in checks),
                negative=sum(not v for p,v in checks),mean_ns=round(elapsed),tested=int(time.time()),digest=fingerprint(rule))


def isolated(rule,worker=None):
    source=Path(__file__).resolve().parent.parent
    script="""import sys,json,resource
sys.path.insert(0,sys.argv[1])
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_CPU,(8,8))
from pr0tect.patches import exercise,Invalid
try:
    print(json.dumps(exercise(*json.load(sys.stdin))))
except Invalid as exc:
    print(json.dumps(dict(error=str(exc)[:180])))
"""
    proc=subprocess.run([sys.executable,'-IB','-c',script,str(source)],input=json.dumps([rule,worker]),
                        text=True,capture_output=True,timeout=10,
                        env={k:os.environ[k] for k in ('LD_LIBRARY_PATH','LANG') if k in os.environ})
    require(proc.returncode==0,'Isolated controls failed. Deployment unchanged.')
    report=json.loads(proc.stdout)
    if 'error' in report:
        raise Invalid(report['error'])
    require(report['digest']==fingerprint(rule))
    return report


def load_pack():
    base=read_pack(Path(__file__).with_name('managed_pack.json').read_bytes())
    extra=read_pack(Path(__file__).with_name('managed_groups.json').read_bytes(),groups=True)
    advisory=read_pack(Path(__file__).with_name('managed_advisories.json').read_bytes(),advisories=True)
    rules=base['rules']+extra['rules']+advisory['rules']
    codes=[r['cve'] for r in rules if r['cve']]
    require(len(codes)==len(set(codes)), 'Ambiguous managed CVE mapping.')
    require(len({r['name'] for r in rules})==len(rules),'Duplicate signed template name.')
    return dict(version=advisory['version'],rules=rules)


def validate_literal(path,method):
    require(isinstance(path,str) and re.fullmatch(r'/[A-Za-z0-9._/-]{2,120}',path)
            and not any(v in ('','.','..') for v in path[1:].split('/')) and '..' not in path
            and path not in ('/settings','/health'),'Use one literal application path without wildcards, query or trailing slash.')
    require(method in ('GET','POST'),'Choose GET or POST.')


def native_check(rule,controls,method,worker=None):
    """Compile a verified pack template or a strictly literal manual check in isolation."""
    import ctypes
    from .waf_worker import Engine
    if rule.get('kind')=='manual-cve':
        require(rule['prefix'] is False and method==rule['method'] and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',rule['name']))
        validate_literal(rule['route'],method)
        method_test='@streq '+method
        routes=paths(rule)
        require(1<=len(routes)<=8 and len(set(routes))==len(routes))
        for route in routes:
            validate_literal(route,method)
        path_test='@streq '+rule['route']
    else:
        template=next((r for r in load_pack()['rules'] if r['name']==rule['name']),None)
        require(template and template['method'] in ('ANY',rule['method']) and rule['method'] in ('GET','POST','ANY') and
                dict(template,method=rule['method'])==rule,'Not a signed template.')
        methods='(?:GET|HEAD|PUT|POST|DELETE|PATCH|OPTIONS)' if rule['method']=='ANY' else rule['method']
        method_test='@rx ^'+methods+'$'
        path_test='@rx ^'+re.escape(rule['route'])+('(?:/|$)' if rule['prefix'] else '$')
    if 'additional' in rule:
        patterns=['[^/]+'.join(re.escape(part) for part in route.split('{user}')) for route in paths(rule)]
        path_test='@rx ^(?:'+'|'.join(patterns)+')$'
    root,settings=worker or ('/',{})
    engine=Engine(Path(root),settings)
    error=ctypes.c_char_p()
    config=(f'SecRule REQUEST_METHOD "{method_test}" "id:10008,phase:1,deny,status:403,log,chain"\n'
            f'SecRule REQUEST_FILENAME "{path_test}" "t:none"\n')
    require(engine.lib.msc_rules_add(engine.rules,config.encode(),ctypes.byref(error))>=0,
            'Template compilation failed')
    for path,expected in controls:
        info=['127.0.0.1','127.0.0.1',443,path,method,[['Host','service.example'],
              ['User-Agent','control'],['Accept','*/*'],['Content-Length','0']]]
        blocked=engine.inspect(info,b'')
        require(('10008' in engine.ids)==expected and (not expected or blocked),
                'Native control mismatch at '+path)
    return dict(engine=engine.manifest['engine'],version=engine.manifest['package'],controls=len(controls),
                inventory=fingerprint(engine.manifest['hashes']),policy=fingerprint(settings.get('policy',{})))
