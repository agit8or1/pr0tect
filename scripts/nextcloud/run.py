"""Single-use Nextcloud over verified loopback HTTPS. No external domains or accounts."""
import asyncio
import base64
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import Request,urlopen

from lab_support import Account
from pr0tect.lab import HOST,ORIGIN,profile,request,LabTLS,Gateway,digest
from web_lab import LOCAL,backend,require,stop

PORT = 18443
URL = f'https://{HOST}:{PORT}'
FILES = '/remote.php/dav/files/lab/'
OCS = '/ocs/v2.php/apps/files_sharing/api/v1/shares'
ROOT = Path('/srv/nc')


def install(password):
    Path('/tmp/sessions').mkdir(mode=0o700)
    Path('/tmp/config').mkdir()
    Path('/tmp/empty').mkdir()
    Path('/tmp/config/local.config.php').write_text("""<?php
$CONFIG = ['skeletondirectory'=>'/tmp/empty','appstoreenabled'=>false,
    'updatechecker'=>false,'knowledgebaseenabled'=>false,'logfile'=>'/tmp/nc.log',
    'overwritehost'=>'portal.atlas.example:18443','overwriteprotocol'=>'https',
    'trusted_domains'=>['portal.atlas.example:18443','localhost']];
""")
    installer = '''$argv = ["occ","maintenance:install","--database=sqlite","--data-dir=/tmp/data",
        "--admin-user=lab","--admin-pass=".trim(stream_get_contents(STDIN)),"--no-interaction"];
        $_SERVER["argv"]=$argv; $_SERVER["argc"]=$argc=count($argv); require "occ";'''
    proc = subprocess.run(['php','-d','memory_limit=512M','-r',installer],cwd=ROOT,
                          input=password.encode(),timeout=80,capture_output=True)
    if proc.returncode:
        print('Nextcloud setup:',proc.stdout.decode(errors='replace').replace(password,'***')[:480],
              proc.stderr.decode(errors='replace').replace(password,'***')[:320])
        raise RuntimeError('Nextcloud setup failed')
    subprocess.run(['php','occ','-V'],cwd=ROOT,check=True)


def browser(password,trust):
    # Drive only the fixture's own Chromium and trust only its temporary issuer.
    db = Path('/tmp/.pki/nssdb')
    db.mkdir(parents=True,exist_ok=True)
    for options in (['-N','--empty-password'],['-A','-n','fixture','-t','C,,','-i',str(trust)]):
        subprocess.run(['certutil','-d','sql:'+str(db),*options],check=True)
    def driver(path,body=None,method=None):
        req = Request('http://127.0.0.1:19515'+path,
                      None if body is None else json.dumps(body).encode(),
                      headers={'Content-Type':'application/json'},method=method)
        with urlopen(req,timeout=35) as response:
            return json.load(response)['value']
    for _ in range(50):
        try:
            if driver('/status')['ready']:
                break
        except OSError:
            pass
        time.sleep(.1)
    flags = ['--headless','--no-sandbox','--disable-dev-shm-usage','--disable-http2',
             '--disable-background-networking','--no-first-run','--disable-gpu']
    props = {'browserName':'chrome','goog:loggingPrefs':{'browser':'ALL'},'goog:chromeOptions':{'args':flags,'binary':'/usr/bin/chromium'},
             'pageLoadStrategy':'eager'}
    sid = driver('/session',{'capabilities':{'alwaysMatch':props}})['sessionId']
    path = '/session/'+sid
    def js(code,*args):
        return driver(path+'/execute/sync',dict(script=code,args=args))
    try:
        driver(path+'/url',dict(url=URL+'/index.php/login'))
        for _ in range(100):
            if js("return !!(document.querySelector('input#user,input[name=user],input[autocomplete=username],input[type=text]') && document.querySelector('input[type=password]'))"):
                break
            time.sleep(.15)
        else:
            print('Nextcloud inputs',js("return [...document.querySelectorAll('input')].map(n=>n.type)"))
            logs = driver(path+'/se/log',{'type':'browser'})
            for entry in logs[:8]:
                msg = entry['message'].split('?')[0]
                print('Nextcloud resource',entry['source'],msg[:95] if msg.startswith(URL) else 'page')
            raise RuntimeError('Login form unavailable')
        def confirmed():
            return driver(path+'/execute/async',{'script':"""const done=arguments[0];
                fetch('/index.php/session-state',{cache:'no-store',credentials:'same-origin',
                    headers:{'requesttoken':document.head.dataset.requesttoken}}).then(r=>r.json())
                    .then(d=>done(d.signedIn===true)).catch(()=>done(null));""",'args':[]})
        require(confirmed() is False,'Unexpected initial browser identity')
        for selector,value in (('input#user,input[name=user],input[autocomplete=username],input[type=text]','lab'),('input[type=password]',password)):
            element = driver(path+'/element',dict(using='css selector',value=selector))
            eid = next(iter(element.values()))
            driver(path+'/element/'+eid+'/value',dict(text=value))
        require(js("return document.querySelector('input[type=password]').value === arguments[0]",password),
                'Password field not ready')
        driver(path+'/element/'+eid+'/value',dict(text=chr(0xe007)))
        for _ in range(50):
            time.sleep(.25)
            if js("return location.pathname !== '/index.php/login'"):
                break
        print('Nextcloud browser path',js("return location.pathname").split('?')[0][:75])
        print('Nextcloud session files',len(list(Path('/tmp/sessions').glob('sess_*'))))
        if confirmed() is not True:
            print('Nextcloud form controls',js("""return [...document.querySelectorAll('form input, form button')]
                .map(n=>[n.type,n.name,n.disabled]).slice(-12)"""))
            raise RuntimeError('Browser session missing')
        print('Nextcloud browser identity confirmed by server after interactive login')
    finally:
        driver(path,method='DELETE')


def workflow(password,trust):
    cred = base64.b64encode(('lab:'+password).encode()).decode()
    def call(method,path,status,body=None,extra=None):
        headers = {'Authorization':'Basic '+cred,'OCS-APIRequest':'true',**(extra or {})}
        code,_,data = request(PORT,trust,method,path,body,headers)
        if code not in status:
            import re
            fault = re.search(rb'<[^<>:]*:exception>([^<>]+)<',data)
            reason = fault[1].decode('ascii','ignore')[:80] if fault else 'unexpected status'
            raise RuntimeError(f'{method} expected {status} received {code}, {reason}')
        return data
    call('PROPFIND',FILES,[207],extra={'Depth':'0'})
    call('MKCOL',FILES+'sync',[201])
    upload = '/remote.php/dav/uploads/lab/'+secrets.token_hex(8)
    final = FILES+'sync/report.txt'
    dest = {'Destination':URL+final}
    call('MKCOL',upload,[201],extra=dest)
    parts = [b'A'*70000,b'B'*32768]
    for i,part in enumerate(parts,1):
        call('PUT',upload+'/'+str(i),[201,204],part,dest)
    payload = b''.join(parts)
    call('MOVE',upload+'/.file',[201,204],extra={**dest,'OC-Total-Length':str(len(payload))})
    require(call('GET',final,[200])==payload,'Assembly mismatch')
    print('Nextcloud WebDAV assembly verified',len(payload))
    failures = []
    for check in (share,sync):
        try:
            check(call,payload,password,trust)
        except Exception as exc:
            print('Nextcloud',check.__name__,type(exc).__name__,str(exc)[:150] if type(exc)==RuntimeError else '')
            failures.append(check.__name__)
    require(not failures,'Incomplete workflows '+str(failures))


def share(call,payload,password,trust):
    fields = urlencode(dict(path='/sync/report.txt',shareType=3,permissions=1)).encode()
    doc = json.loads(call('POST',OCS+'?format=json',[200,201],fields,
                    {'Content-Type':'application/x-www-form-urlencoded'}))['ocs']
    require(doc['meta']['status']=='ok' and int(doc['data']['share_type'])==3,'Share creation failed')
    require(int(doc['data']['permissions']) in (1,17),'Unexpected write or delete permission')
    print('Nextcloud reported link permissions',int(doc['data']['permissions']))
    ref = str(int(doc['data']['id']))
    saved = json.loads(call('GET',OCS+'/'+ref+'?format=json',[200]))['ocs']['data']
    if isinstance(saved,list):
        saved, = saved
    require(str(saved['id'])==ref and saved['path']=='/sync/report.txt','Share reference mismatch')
    call('DELETE',OCS+'/'+ref+'?format=json',[200])
    call('GET',OCS+'/'+ref+'?format=json',[404])
    print('Nextcloud link created, read back and revoked')


def sync(call,payload,password,trust):
    folder = Path('/tmp/sync')
    folder.mkdir()
    (folder/'client.txt').write_bytes(b'fixture')
    netrc = Path('/tmp/.netrc')
    netrc.touch(mode=0o600)
    netrc.write_text('machine '+HOST+' login lab password '+password+'\n')
    result = subprocess.run(['nextcloudcmd','-n','--path','/sync',str(folder),URL],
            cwd='/tmp',env=dict(os.environ,SSL_CERT_FILE=str(trust)),capture_output=True,timeout=60)
    if result.returncode or not (folder/'report.txt').exists():
        output = (result.stdout+result.stderr).lower()
        markers = [s for s in ('certificate','ssl','401','403','404','unable','not found','unknown option',
                   'invalid option','untrusted','permission','refused','credentials','error') if s.encode() in output]
        for flag in ('self-signed','hostname','issuer','ssl handshake','authentication','not authorized',
                     'connection closed','protocol','could not','timeout','error transferring','not trusted'):
            if flag.encode() in output:
                print('Nextcloud sync diagnostic',flag)
        raise RuntimeError(f'Native sync failed {result.returncode} {markers}')
    require((folder/'report.txt').read_bytes()==payload,'Download mismatch')
    require(call('GET',FILES+'sync/client.txt',[200])==b'fixture','Upload mismatch')
    print('Nextcloud native sync verified in both directions')


async def main():
    require(set(os.listdir('/sys/class/net'))=={'lo'} and os.geteuid()!=0 and
            Path('/.dockerenv').exists(),'Requires isolated fixture')
    password = secrets.token_hex(20)
    install(password)
    async with AsyncExitStack() as stack:
        async def spawn(*cmd):
            proc = await asyncio.create_subprocess_exec(*cmd,cwd=ROOT,stdout=subprocess.DEVNULL,
                                                        stderr=subprocess.DEVNULL)
            stack.push_async_callback(stop,proc)
        await spawn('php','-d','session.save_path=/tmp/sessions','-d','memory_limit=512M','-d','display_errors=0','-S',LOCAL+':18080','/lab/router.php')
        state = Path('/tmp/state')
        inv = stack.enter_context(Account(state).open())
        def register(host,port):
            doc = json.loads(profile(host,port))
            doc['product'] = doc['observations'][0]['product'] = 'Nextcloud'
            data = json.dumps(doc).encode()
            inv.apply(data,0,'Isolated Nextcloud',approved=digest(data))
        register(ORIGIN,8443)
        tls = LabTLS(state,inv,'origin')
        tls.refresh()
        server = await asyncio.start_server(backend,LOCAL,0,ssl=tls.context)
        await stack.enter_async_context(server)
        register(HOST,server.sockets[0].getsockname()[1])
        routes = [dict(path=path,methods=['GET','POST','PROPFIND'],max_bytes=65536,content_types=[])
                  for path in ('/index.php/login','/remote.php/dav/','/status.php')]
        inv.save_policy(json.dumps(dict(tenant='atlas',service='portal',mode='monitor',
                                        version=1,routes=routes)).encode(),0,'Monitor')
        gateway = Gateway(state,inv,'portal',tls.public_root)
        gateway.tls.protocols = ['http/1.1']
        await gateway.start(PORT)
        stack.push_async_callback(gateway.close)
        trust = gateway.tls.public_root
        anchors = Path('/tmp/client-trust')
        anchors.mkdir(mode=0o700)
        (anchors/'issuer.pem').write_bytes(trust.read_bytes())
        subprocess.run(['openssl','rehash',str(anchors)],check=True)
        (anchors/'ca-certificates.crt').symlink_to(anchors/'issuer.pem')
        os.environ.update(SSL_CERT_DIR=str(anchors),SSL_CERT_FILE=str(trust))
        await spawn('chromedriver','--port=19515')
        errors = []
        for test in (workflow,browser):
            try:
                await asyncio.to_thread(test,password,trust)
            except Exception as exc:
                if hasattr(exc,'read'):
                    try:
                        print('Nextcloud browser protocol',json.load(exc)['value']['error'])
                    except (KeyError,ValueError):
                        pass
                print('Nextcloud',test.__name__,type(exc).__name__,str(exc)[:125] if type(exc)==RuntimeError else '')
                errors.append(test.__name__)
        if errors:
            print('Nextcloud login statuses',[(r['metadata'].get('method'),r['metadata'].get('status'))
                  for r in inv.events('portal')['events'] if r['kind']=='request'
                  and r['metadata'].get('route')=='/index.php/login'])
        if errors and Path('/tmp/nc.log').exists():
            for line in Path('/tmp/nc.log').read_text().splitlines()[-5:]:
                try:
                    evt = json.loads(line)
                    message = str(evt.get('message','')).lower()
                    flags = [key for key in ('session','read-only','permissions','permission denied','missing',
                        'login failed','csrf','headers','token','failed to open','not found','undefined') if key in message]
                    print('Nextcloud diagnostic',evt.get('app'),evt.get('level'),flags,
                          evt.get('exception',{}).get('Exception'))
                except (ValueError,AttributeError):
                    pass
        require(not errors,'Failed checks '+str(errors))


if __name__=='__main__':
    asyncio.run(main())
