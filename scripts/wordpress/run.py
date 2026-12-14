"""Disposable WordPress workflows through the actual HTTPS monitor."""
import asyncio
from contextlib import AsyncExitStack
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import secrets
import subprocess
from urllib.parse import urlencode

from lab_support import Account
from pr0tect.lab import HOST,ORIGIN,profile,request,LabTLS,Gateway,digest

LOCAL = '127.0.0.1'


def require(value,label):
    if not value:
        raise RuntimeError(label)


async def stop(proc):
    if proc.returncode is None:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(),4)
        except TimeoutError:
            proc.kill()
            await proc.wait()


async def backend(reader,writer):
    # Only a TLS adapter. Both HTTP endpoints close after one exchange.
    remote = None
    try:
        src,remote = await asyncio.open_connection(LOCAL,18080)
        async def forward(r,w):
            while chunk:=await r.read(16384):
                w.write(chunk)
                await w.drain()
        send = asyncio.create_task(forward(reader,remote))
        try:
            await asyncio.wait_for(forward(src,writer),10)
        finally:
            send.cancel()
            await asyncio.gather(send,return_exceptions=True)
    finally:
        if remote:
            remote.close()
        writer.close()


def workflow(port,ca,password):
    cookies = {}
    def call(method,path,expected,body=None,headers=None):
        fields = dict(headers or {})
        if cookies:
            fields['Cookie'] = '; '.join(k+'='+v for k,v in cookies.items())
        status,response,data = request(port,ca,method,path,body,fields)
        require(status==expected,f'{method} {path} expected {expected}, received {status}')
        for name,value in response:
            if name.lower()=='set-cookie':
                jar = SimpleCookie(value)
                cookies.update({k:v.value for k,v in jar.items()})
        return data
    posts = '/index.php?rest_route=/wp/v2/posts'
    call('POST',posts,401,b'{}',{'Content-Type':'application/json'})
    call('GET','/wp-login.php',200)
    call('POST','/wp-login.php',302,urlencode(dict(log='labeditor',pwd=password,testcookie='1')).encode(),
         {'Content-Type':'application/x-www-form-urlencoded'})
    require(any(k.startswith('wordpress_logged_in_') for k in cookies),'No login session')
    token = call('GET','/wp-admin/admin-ajax.php?action=rest-nonce',200).strip()
    require(len(token)==10,'REST nonce missing')
    auth = {'X-WP-Nonce':token.decode('ascii')}
    fields = {**auth,'Content-Type':'application/json'}
    result = json.loads(call('POST',posts,201,b'{"title":"First draft","status":"draft"}',fields))
    item = posts+'/'+str(result['id'])
    call('POST',item,200,b'{"title":"Edited draft"}',fields)
    saved = json.loads(call('GET',item+'&context=edit',200,headers=auth))
    require(saved['title']['raw']=='Edited draft' and saved['status']=='draft','Draft mismatch')
    media = '/index.php?rest_route=/wp/v2/media'
    payload = b'private fixture text only'
    uploaded = json.loads(call('POST',media,201,payload,{**auth,'Content-Type':'text/plain',
                    'Content-Disposition':'attachment; filename="fixture.txt"'}))
    require(uploaded['mime_type']=='text/plain','Media type mismatch')
    fetched = json.loads(call('GET',media+'/'+str(uploaded['id']),200,headers=auth))
    require(fetched['id']==uploaded['id'],'Attachment mismatch')
    require(any(p.read_bytes()==payload for p in Path('/tmp/uploads').rglob('fixture.txt')),'File mismatch')
    print('WordPress monitor passed login, anonymous denial, draft edit, REST readback and media upload')


async def main():
    require(set(os.listdir('/sys/class/net'))=={'lo'} and os.geteuid()!=0 and
            Path('/.dockerenv').exists(),'Requires the isolated web fixture')
    async with AsyncExitStack() as stack:
        async def spawn(*cmd):
            proc = await asyncio.create_subprocess_exec(*cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            stack.push_async_callback(stop,proc)
            return proc
        Path('/tmp/uploads').mkdir()
        subprocess.run(['mariadb-install-db','--no-defaults','--datadir=/tmp/db',
                        '--auth-root-authentication-method=normal','--skip-test-db'],
                       check=True,stdout=subprocess.DEVNULL,timeout=30)
        db = await spawn('mariadbd','--no-defaults','--datadir=/tmp/db','--socket=/tmp/db.sock',
                         '--skip-networking','--pid-file=/tmp/db.pid','--innodb-log-file-size=8M',
                         '--innodb-buffer-pool-size=32M')
        for _ in range(100):
            if Path('/tmp/db.sock').exists() and subprocess.run(['mariadb','--no-defaults',
                    '-uroot','--socket=/tmp/db.sock','-e','CREATE DATABASE fixture'],
                    stderr=subprocess.DEVNULL).returncode==0:
                break
            require(db.returncode is None,'Database exited')
            await asyncio.sleep(.1)
        else:
            raise RuntimeError('Database timeout')
        password = secrets.token_hex(20)
        subprocess.run(['php','install.php'],input=password.encode(),check=True,timeout=30)
        php = await spawn('php','-d','display_errors=0','-S',LOCAL+':18080','-t','/srv/wp')
        state = Path('/tmp/state')
        inv = stack.enter_context(Account(state).open())
        def register(host,port):
            doc = json.loads(profile(host,port))
            doc['product'] = doc['observations'][0]['product'] = 'WordPress'
            data = json.dumps(doc).encode()
            inv.apply(data,0,'Isolated WordPress',approved=digest(data))
        register(ORIGIN,8443)
        tls = LabTLS(state,inv,'origin')
        tls.refresh()
        server = await asyncio.start_server(backend,LOCAL,0,ssl=tls.context)
        await stack.enter_async_context(server)
        register(HOST,server.sockets[0].getsockname()[1])
        routes = [dict(path=path,methods=['GET','POST'],max_bytes=65536,content_types=[])
                  for path in ('/wp-login.php','/index.php','/wp-admin/admin-ajax.php')]
        inv.save_policy(json.dumps(dict(tenant='atlas',service='portal',mode='monitor',
                                        version=1,routes=routes)).encode(),0,'Monitor')
        gateway = Gateway(state,inv,'portal',tls.public_root)
        await gateway.start()
        stack.push_async_callback(gateway.close)
        require(php.returncode is None,'PHP exited')
        await asyncio.to_thread(workflow,gateway.port,gateway.tls.public_root,password)


if __name__=='__main__':
    asyncio.run(main())
