"""Isolated libModSecurity v3 request/response transaction worker. No request logging."""
import ctypes as ct
import json
from pathlib import Path
import resource
import struct
import sys

import re
if __package__:
    from .inventory import inventory, RULES, SETUP, sha
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from inventory import inventory, RULES, SETUP, sha

P, S, I = ct.c_void_p, ct.c_char_p, ct.c_int


class Intervention(ct.Structure):
    _fields_ = [('status', I), ('pause', I), ('url', P), ('log', P), ('disruptive', I)]


SETTINGS = rb"""
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[a-z0-9.+-]+[+])?json(?:[ ;]|$)" "id:10001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:10002,phase:2,deny,status:403,nolog"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:10003,phase:2,deny,status:403,nolog"
SecRule TX:/^MSC_/ "!@streq 0" "id:10004,phase:2,deny,status:403,nolog"
"""


class Engine:
    def __init__(self, root, settings=None):
        settings = settings or {}
        policy = settings.get('policy',{})
        self.manifest = manifest = inventory(root,settings.get('expected'))
        if settings.get('version'):
            manifest['package'] = settings['version']
        manifest['policy'] = policy
        lib = self.lib = ct.CDLL('libmodsecurity.so.3')
        for name, result, args in [
            ('who_am_i',S,[P]), ('set_log_cb',None,[P,P,I]), ('init',P,[]), ('create_rules_set',P,[]), ('rules_add',I,[P,S,ct.POINTER(S)]),
            ('rules_add_file',I,[P,S,ct.POINTER(S)]), ('new_transaction',P,[P,P,P]),
            ('process_connection',I,[P,S,I,S,I]), ('process_uri',I,[P,S,S,S]),
            ('add_request_header',I,[P,S,S]), ('process_request_headers',I,[P]),
            ('append_request_body',I,[P,S,ct.c_size_t]), ('process_request_body',I,[P]),
            ('add_response_header',I,[P,S,S]), ('process_response_headers',I,[P,I,S]),
            ('append_response_body',I,[P,S,ct.c_size_t]), ('process_response_body',I,[P]),
            ('get_response_body_length',ct.c_size_t,[P]),
            ('intervention',I,[P,ct.POINTER(Intervention)]), ('transaction_cleanup',None,[P])
        ]:
            fn = getattr(lib,'msc_'+name)
            fn.argtypes, fn.restype = args, result
        self.free = ct.CDLL(None).free
        self.free.argtypes, self.free.restype = [P], None
        self.engine = lib.msc_init()
        self.rules = lib.msc_create_rules_set()
        error = S()
        if not self.engine or not self.rules:
            raise RuntimeError('Engine unavailable')
        manifest['failed'] = []
        manifest['engine'] = lib.msc_who_am_i(self.engine).decode()
        self.ids = []
        @ct.CFUNCTYPE(None,P,S)
        def log(_,message):
            # Extract structured numeric fields only. Never copy log text into IPC.
            if match := re.search(rb'\[id "(\d+)"\]',message or b''):
                self.ids.append(match[1].decode())
        self.callback = log
        lib.msc_set_log_cb(self.engine,log,1)
        if manifest['errors']:
            raise RuntimeError('Invalid rule package')
        if settings.get('hashes') and manifest['hashes']!=settings['hashes']:
            raise RuntimeError('Staged file integrity mismatch')
        config = SETTINGS
        if policy.get('mode')=='monitor':
            config = config.replace(b'SecRuleEngine On',b'SecRuleEngine DetectionOnly')
        def add(raw):
            if lib.msc_rules_add(self.rules,raw,ct.byref(error))<0:
                raise RuntimeError('Engine rejected gateway configuration')
        outbound = policy.get('outbound',0)
        if outbound:
            # No MIME allow-list. Check the exact buffered byte count before evaluating phase 4.
            config = config.replace(b'SecResponseBodyAccess Off',b'''SecResponseBodyAccess On
SecResponseBodyLimit 4194304
SecResponseBodyLimitAction Reject
''')
        add(config)
        def load(path):
            n = lib.msc_rules_add_file(self.rules,bytes(path),ct.byref(error))
            if n<0 or sha(path)!=manifest['hashes'][path.name]:
                manifest['failed'] = [path.name]
                raise RuntimeError('Rejected or changed file '+path.name)
            manifest['loaded'].append(path.name)
        load(root/SETUP)
        if policy:
            add(('SecAction "id:10005,phase:1,pass,nolog,setvar:tx.paranoia_level=%d,'
                 'setvar:tx.executing_paranoia_level=%d,setvar:tx.blocking_paranoia_level=%d,'
                 'setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=%d"'
                 % (policy['level'],policy['level'],policy['level'],policy['level'],policy['threshold'])).encode())
            if outbound:
                add(('SecAction "id:10007,phase:1,pass,nolog,setvar:tx.outbound_anomaly_score_threshold=%d"'
                     % outbound).encode())
            if policy.get('rule'):
                action = 'ruleRemoveById='+policy['rule']
                if policy.get('arg'):
                    action = 'ruleRemoveTargetById='+policy['rule']+';ARGS:'+policy['arg']
                add(('SecRule REQUEST_URI "@rx ^'+policy['route']+r'(?:\?|$)" '
                     '"id:10006,phase:1,pass,nolog,t:none,ctl:'+action+'"').encode())
        for name in manifest['files']:
            if name.startswith('REQUEST-') or (outbound and name.startswith('RESPONSE-')):
                load(root/RULES/name)
        if outbound and not any(n.startswith('RESPONSE-') for n in manifest['loaded']):
            raise RuntimeError('Missing response rules')
        controls = [v for name in manifest['loaded'] for v in manifest['controls'].get(name,[])]
        if any(re.match(r'(?i)(include|secruleengine)',v) for v in controls):
            raise RuntimeError('Cannot verify nested includes or engine overrides')
        removed = set()
        for directive in controls:
            if directive.lower().startswith('secruleremovebyid '):
                for lo,hi in re.findall(r'(\d+)(?:-(\d+))?',directive):
                    removed.update(code for code in manifest['ids'] if int(lo)<=int(code)<=int(hi or lo))
        manifest['removed'] = sorted(removed)
        manifest['settings'] = dict(mode=policy.get('mode','block'),level=policy.get('level'),
                                    threshold=policy.get('threshold'),response=bool(outbound),outbound=outbound)
        for field,key in [('level','(?:blocking_)?paranoia_level'),('threshold','inbound_anomaly_score_threshold')]:
            values = [int(v) for item in controls for v in re.findall(r'(?i)tx\.'+key+r'=(\d+)$',item)]
            if not policy and len(set(values))==1:
                manifest['settings'][field] = values[0]
        for row in manifest['rows']:
            row['removed'] = row['id'] in removed
            row['loaded'] = row['source'] in manifest['loaded']
        manifest['accepted_ids'] = sorted(row['id'] for row in manifest['rows'] if row['loaded'])
        manifest['ready'] = True

    def inspect(self, info, body, origin=None):
        self.outcome = None
        self.response_ids = []
        self.ids.clear()
        peer, address, port, target, method, headers = info
        m = self.lib
        tx = m.msc_new_transaction(self.engine,self.rules,None)
        if not tx:
            raise RuntimeError('No transaction')
        def blocked():
            result = Intervention(200,0,None,None,0)
            try:
                decision = bool(m.msc_intervention(tx,ct.byref(result)))
                if result.log:
                    if match := re.search(rb'\[id "(\d+)"\]',ct.string_at(result.log)):
                        self.ids.append(match[1].decode())
                return decision
            finally:
                self.free(result.url)
                self.free(result.log)
        try:
            if m.msc_process_connection(tx,peer.encode(),0,address.encode(),port)!=1 or blocked():
                return True
            if m.msc_process_uri(tx,target.encode('latin1'),method.encode(),b'1.1')!=1 or blocked():
                return True
            for name,value in headers:
                if m.msc_add_request_header(tx,name.encode('latin1'),value.encode('latin1'))!=1:
                    return True
            if m.msc_process_request_headers(tx)!=1 or blocked():
                return True
            if body and m.msc_append_request_body(tx,body,len(body))!=1:
                return True
            if m.msc_process_request_body(tx)!=1 or blocked():
                return True
            if origin is None:
                return False
            status,headers,body = origin(sorted(set(self.ids)))
            self.outcome = 'response'
            start = len(self.ids)
            try:
                encoded = False
                for name,value in headers:
                    if name.lower()=='content-encoding' and value.strip().lower()!='identity':
                        encoded = True
                    if m.msc_add_response_header(tx,name.encode('latin1'),value.encode('latin1'))!=1:
                        raise RuntimeError('Invalid origin headers')
                if m.msc_process_response_headers(tx,status,b'HTTP/1.1')!=1:
                    raise RuntimeError('Response headers rejected')
                if blocked():
                    return True
                if body and encoded:
                    self.outcome = 'encoded'
                    return self.manifest['settings']['mode']=='block'
                if body and m.msc_append_response_body(tx,body,len(body))!=1:
                    raise RuntimeError('Response buffering failed')
                if m.msc_get_response_body_length(tx)!=len(body):
                    self.outcome = 'incomplete'
                    return self.manifest['settings']['mode']=='block'
                if m.msc_process_response_body(tx)!=1:
                    raise RuntimeError('Response processing failed')
                return blocked()
            finally:
                self.response_ids = sorted(set(self.ids[start:]))
        finally:
            m.msc_transaction_cleanup(tx)


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    inp,out = sys.stdin.buffer,sys.stdout.buffer
    def send(data):
        raw = json.dumps(data,separators=(',',':')).encode()
        out.write(struct.pack('!I',len(raw))+raw)
        out.flush()
    engine = Engine.__new__(Engine)
    try:
        engine.__init__(Path(sys.argv[1]),json.loads(inp.readline(1048576)))
    except Exception as exc:
        failed = getattr(engine,'manifest',dict(errors=[]))
        failed['errors'].append(str(exc)[:160])
        failed['ready'] = False
        send(failed)
        sys.exit(1)
    send(engine.manifest)
    def origin(ids):
        send(dict(proceed=True,ids=ids))
        n,size = struct.unpack('!II',inp.read(8))
        if n>131072 or size>4194304:
            raise ValueError('Invalid origin frame')
        status,headers = json.loads(inp.read(n))
        body = inp.read(size)
        if len(body)!=size:
            raise EOFError
        return status,headers,body

    while frame := inp.read(8):
        n,size = struct.unpack('!II',frame)
        if n>131072 or size>1048576:
            break
        meta = json.loads(inp.read(n))
        body = inp.read(size)
        if len(body)!=size:
            break
        inspect_response = meta.pop()
        if inspect_response and not engine.manifest['settings']['response']:
            break
        denied = engine.inspect(meta,body,origin if inspect_response else None)
        send(dict(blocked=denied,ids=sorted(set(engine.ids)),response=engine.outcome,
                  response_ids=engine.response_ids))
