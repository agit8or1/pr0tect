"""Isolated libModSecurity v3 inbound transaction worker. No request logging."""
import ctypes as ct
import json
from pathlib import Path
import resource
import struct
import sys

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
    def __init__(self, root):
        lib = self.lib = ct.CDLL('libmodsecurity.so.3')
        for name, result, args in [
            ('init',P,[]), ('create_rules_set',P,[]), ('rules_add',I,[P,S,ct.POINTER(S)]),
            ('rules_add_file',I,[P,S,ct.POINTER(S)]), ('new_transaction',P,[P,P,P]),
            ('process_connection',I,[P,S,I,S,I]), ('process_uri',I,[P,S,S,S]),
            ('add_request_header',I,[P,S,S]), ('process_request_headers',I,[P]),
            ('append_request_body',I,[P,S,ct.c_size_t]), ('process_request_body',I,[P]),
            ('intervention',I,[P,ct.POINTER(Intervention)]), ('transaction_cleanup',None,[P])
        ]:
            fn = getattr(lib,'msc_'+name)
            fn.argtypes, fn.restype = args, result
        self.free = ct.CDLL(None).free
        self.free.argtypes, self.free.restype = [P], None
        self.engine = lib.msc_init()
        self.rules = lib.msc_create_rules_set()
        error = S()
        if not self.engine or not self.rules or lib.msc_rules_add(self.rules,SETTINGS,ct.byref(error))<0:
            raise RuntimeError('WAF configuration rejected')
        folder = root/'usr/share/modsecurity-crs/rules'
        files = sorted(folder.glob('REQUEST-*.conf'))
        for group in ('901','920','930','931','932','933','941','942','949'):
            if not any(p.name.startswith('REQUEST-'+group+'-') for p in files):
                raise RuntimeError('Missing CRS group '+group)
        for path in [root/'etc/modsecurity/crs/crs-setup.conf',*files]:
            if lib.msc_rules_add_file(self.rules,bytes(path),ct.byref(error))<0:
                raise RuntimeError('Failed to load '+path.name)

    def inspect(self, info, body):
        peer, address, port, target, method, headers = info
        m = self.lib
        tx = m.msc_new_transaction(self.engine,self.rules,None)
        if not tx:
            raise RuntimeError('No transaction')
        def blocked():
            result = Intervention(200,0,None,None,0)
            try:
                return bool(m.msc_intervention(tx,ct.byref(result)))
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
            return m.msc_process_request_body(tx)!=1 or blocked()
        finally:
            m.msc_transaction_cleanup(tx)


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    engine = Engine(Path(sys.argv[1]))
    inp,out = sys.stdin.buffer,sys.stdout.buffer
    out.write(b'R')
    out.flush()
    while frame := inp.read(8):
        n,size = struct.unpack('!II',frame)
        if n>131072 or size>1048576:
            break
        meta = json.loads(inp.read(n))
        body = inp.read(size)
        if len(body)!=size:
            break
        out.write(b'B' if engine.inspect(meta,body) else b'A')
        out.flush()
