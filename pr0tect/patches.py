"""Signed path mitigations and manual CVE checks. No executable rule text or model-supplied expressions."""
import json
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


def read_pack(raw):
    data=json.loads(raw,object_pairs_hook=_unique)
    body=data['payload']
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC)).verify(
            bytes.fromhex(data['signature']),json.dumps(body,sort_keys=True,separators=(',',':')).encode())
    except (ValueError,InvalidSignature):
        raise Invalid('Managed pack signature rejected.') from None
    require(type(body['version']) is int and body['version']>0 and 0<len(body['rules'])<=128)
    seen=set()
    for rule in body['rules']:
        require(re.fullmatch('[a-z][a-z0-9-]{1,60}',rule['name']) and rule['name'] not in seen)
        require(re.fullmatch(r'/[a-zA-Z0-9._/-]{2,120}',rule['route']) and '..' not in rule['route']
                and rule['method'] in ('GET','POST','ANY') and type(rule['prefix']) is bool)
        seen.add(rule['name'])
    return body


def matches(rule,path,method):
    target=rule['route']
    return (rule['method'] in ('ANY',method) and
            (path==target or (rule['prefix'] and path.startswith(target+'/'))))


def exercise(rule):
    """Exercise the same matcher in a disposable process with no gateway state."""
    from .validation import benchmark
    target=rule['route']
    method=rule['method'] if rule['method']!='ANY' else 'GET'
    checks=[(target,True),(target+'/item',rule['prefix']),(target+'-public',False),
            ('/',False),('/settings',False),('/health',False)]
    require(all(matches(rule,p,method)==expected for p,expected in checks),'Control failed')
    start=time.perf_counter_ns()
    for _ in range(1000):
        for path,_ in checks:
            matches(rule,path,method)
    elapsed=(time.perf_counter_ns()-start)/6000
    limits=benchmark(dict(route=target,methods=[]))
    require(elapsed<100000 and limits['worst_batch_ns']<=limits['max_ns'],'Rule latency exceeded budget')
    native=native_check(rule,checks,method) if Path('/var/lib/dpkg/info/modsecurity-crs.list').exists() else None
    return dict(native=native,controls=len(checks),mean_ns=round(elapsed),tested=int(time.time()),digest=fingerprint(rule))


def isolated(rule):
    source=Path(__file__).resolve().parent.parent
    script='import sys,json;sys.path.insert(0,sys.argv[1]);from pr0tect.patches import exercise;print(json.dumps(exercise(json.load(sys.stdin))))'
    proc=subprocess.run([sys.executable,'-IB','-c',script,str(source)],input=json.dumps(rule),
                        text=True,capture_output=True,timeout=10)
    require(proc.returncode==0,'Isolated controls failed. Deployment unchanged.')
    report=json.loads(proc.stdout)
    require(report['digest']==fingerprint(rule))
    return report


def load_pack():
    return read_pack(Path(__file__).with_name('managed_pack.json').read_bytes())


def validate_literal(path,method):
    require(isinstance(path,str) and re.fullmatch(r'/[A-Za-z0-9._/-]{2,120}',path)
            and not any(v in ('','.','..') for v in path[1:].split('/')) and '..' not in path
            and path not in ('/settings','/health'),'Use one literal application path without wildcards, query or trailing slash.')
    require(method in ('GET','POST'),'Choose GET or POST.')


def native_check(rule,controls,method):
    """Compile a verified pack template or a strictly literal manual check in isolation."""
    import ctypes
    from .waf_worker import Engine
    if rule.get('kind')=='manual-cve':
        require(rule['prefix'] is False and method==rule['method'] and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',rule['name']))
        validate_literal(rule['route'],method)
        method_test='@streq '+method
        path_test='@streq '+rule['route']
    else:
        template=next((r for r in load_pack()['rules'] if r['name']==rule['name']),None)
        require(template and rule['method'] in ('GET','POST','ANY') and
                dict(template,method=rule['method'])==rule,'Not a signed template.')
        methods='(?:GET|HEAD|PUT|POST|DELETE|PATCH|OPTIONS)' if rule['method']=='ANY' else rule['method']
        method_test='@rx ^'+methods+'$'
        path_test='@rx ^'+re.escape(rule['route'])+('(?:/|$)' if rule['prefix'] else '$')
    engine=Engine(Path('/'))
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
                'Native control mismatch')
    return dict(engine=engine.manifest['engine'],version=engine.manifest['package'],controls=len(controls))
