"""Managed network contexts and frontends. Only bind assigned private addresses."""
import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
from urllib.parse import unquote_to_bytes

from .admin_security import networks
from .profile import Invalid, identifier, _shape, _unique
from .transport import read_request, Refused


def require(ok, message):
    if not ok:
        raise Invalid(message)


def interfaces():
    result = []
    for nic in json.loads(subprocess.check_output(['/usr/sbin/ip','-j','-4','addr','show','up'],timeout=3)):
        for entry in nic['addr_info']:
            if entry['family']=='inet':
                result.append(dict(interface=nic['ifname'],address=entry['local']))
    return result


class Fabric:
    def __init__(self, routes):
        self.routes = routes
        self.file = routes.folder/'network'/'contexts.json'
        self.fronts = {}
        self.pending = {}
        self.contexts = {}
        if self.file.exists():
            self.contexts = json.loads(self.file.read_bytes(),object_pairs_hook=_unique)

    def context(self, name):
        if name=='default':
            return dict(tenant='default',network='0.0.0.0/0',address=self.routes.bind,interface='',public='')
        require(name in self.contexts,'Select a registered network context.')
        from .live import PRIVATE
        ctx = self.contexts[name]
        _shape(ctx,{'name','tenant','network','address','interface','public'})
        require(ctx['name']==name and name==identifier(name),'Network ID mismatch.')
        identifier(ctx['tenant'])
        require(ctx['interface'] and networks(ctx['network']) and
                any(ipaddress.IPv4Address(ctx['address']) in net for net in PRIVATE),
                'Restore a private VIP, interface and authorized client networks.')
        return ctx

    def change(self, action, data):
        name = identifier(data['name'])
        candidate = self.contexts.copy()
        if action=='network-remove':
            require(name in candidate and not self.routes.failed and
                    not any(i.route['network']==name for i in self.routes.items.values()),
                    'Network in use or unresolved services present.')
            del candidate[name]
        else:
            from .live import PRIVATE
            _shape(data,{'name','tenant','network','address','interface','public'})
            require(name!='default' and name not in candidate and len(candidate)<128,'Choose a new context ID.')
            identifier(data['tenant'])
            ip = ipaddress.IPv4Address(data['address'])
            require(any(ip in n for n in PRIVATE) and
                    dict(address=str(ip),interface=data['interface']) in interfaces(),
                    'Choose a private address assigned to the selected interface.')
            require(networks(data['network']),'Specify authorized client networks.')
            if data['public']:
                ipaddress.IPv4Address(data['public'])
            candidate[name]=data
        self.file.parent.mkdir(mode=0o700,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.file.parent) as folder:
            path=os.path.join(folder,'contexts')
            with open(path,'x') as out:
                json.dump(candidate,out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(path,self.file)
        self.contexts=candidate
        self.routes.pending.clear()
        self.pending.clear()

    def check(self, item, prior=None):
        if item.c['kind']=='https' and getattr(self.routes,'failed',[]):
            require(not any(o.key==item.key and o is not item and o is not prior for o in self.routes.items.values()),
                    'Resolve failed service records before sharing this socket.')
        require(self.context(item.route['network'])==item.context,'Context changed. Test again.')
        for other in self.routes.items.values():
            if other is prior or other is item:
                continue
            public=item.context.get('public')
            if (public and public==other.context.get('public') and item.key[2]==other.key[2]
                    and (item.route['public_port'] or item.key[1])==(other.route['public_port'] or other.key[1])):
                require(item.key==other.key,'Firewall VIP and port already map to another endpoint.')
            if item.key[:3]!=other.key[:3]:
                continue
            if item.key!=other.key and all((item.key[3],other.key[3])):
                continue
            mode=item.route['dispatch']
            if (item.key==other.key and item.c['kind']==other.c['kind']=='tcp'
                    and mode==other.route['dispatch'] and mode!='dedicated'):
                if mode=='sni':
                    require(item.c['host']!=other.c['host'],'Duplicate TLS passthrough hostname.')
                else:
                    require(not any(a.overlaps(b) for a in item.sources for b in other.sources),
                            'Source routing requires disjoint private tenant networks.')
                continue
            require(item.key==other.key and item.c['kind']==other.c['kind']=='https',
                    'Conflicting frontend. Select compatible HTTPS or explicit shared TCP routes.')
            if item.c['host']==other.c['host']:
                require((item.route['public_port'] or item.c['port'])==(other.route['public_port'] or other.c['port']),
                        'All paths for one domain must use the same public port.')
                require(item.route['network']==other.route['network'],'A domain cannot cross tenant contexts.')
                require(item.route['prefix']!=other.route['prefix'] or item.route['exact']!=other.route['exact'],
                        'Duplicate domain and path.')
                require(item.c['cert']==other.c['cert'],'Paths on one hostname must share its certificate.')

    def view(self):
        return dict(contexts=self.contexts,frontends=[dict(address=k[0],port=k[1],transport=k[2],
                    interface=k[3],services=sorted(x.c['name'] for x in self.routes.items.values() if x.key==k))
                    for k in sorted({x.key for x in self.routes.items.values()})])

def binding(item):
    address,port,transport,device=item.key
    if device:
        require(dict(address=address,interface=device) in interfaces(),'VIP is no longer on this interface.')
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM if transport=='tcp' else socket.SOCK_DGRAM)
    try:
        if device:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,device.encode()+b'\0')
        if transport=='tcp':
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((address,port))
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


class Frontend:
    """One TLS socket. Revalidate the selected identity before HTTP dispatch."""
    def __init__(self, fabric, key):
        self.fabric, self.key = fabric,key
        self.members = set()
        self.pending = set()
        self.server = None

    def group(self, host):
        return [s for s in self.members if s.c['host']==host]

    def sni(self, connection, name, context):
        group=self.group((name or '').lower())
        if not group or len({s.c['cert'] for s in group})!=1:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        owner=group[0]
        problem=owner.sni(connection,owner.c['host'],context)
        if problem:
            return problem
        connection.pr0tect_route=(owner.c['host'],owner.route['network'],frozenset(group))

    async def attach(self,item):
        if not self.server:
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version=ssl.TLSVersion.TLSv1_2
            tls.options |= ssl.OP_NO_TICKET
            tls.sni_callback=self.sni
            self.server=await asyncio.start_server(self.accept,sock=binding(item),ssl=tls,
                                                    ssl_handshake_timeout=5,limit=16384)
        self.members.add(item)
        item.server=self.server

    async def detach(self,item):
        self.members.discard(item)
        item.server=None
        if not self.members:
            self.fabric.fronts.pop(self.key,None)
            self.server.close()
            for task in list(self.pending):
                task.cancel()
            await self.server.wait_closed()

    async def accept(self,reader,writer):
        task=asyncio.current_task()
        sslobj=writer.get_extra_info('ssl_object')
        selected=getattr(sslobj,'pr0tect_route',None)
        if not selected or len(self.pending)>=128:
            writer.close()
            return
        host,network,snapshot=selected
        self.pending.add(task)
        try:
            group=self.group(host)
            if set(group)!=snapshot:
                return
            owner=group[0]
            if len(group)==1 and owner.route['prefix']=='/' and not owner.route['exact'] and self.reserved(host)==[owner]:
                self.pending.discard(task)
                return await owner.handle(reader,writer)
            peer=writer.get_extra_info('peername')[0]
            if all(i.source_denial(peer) for i in group):
                raise Refused(403)
            parsed=await asyncio.wait_for(read_request(reader,writer,host,owner.route['public_port'] or self.key[1]),10)
            if set(self.group(host))!=snapshot:
                raise Refused(421)
            path=unquote_to_bytes(parsed[1].head.target.partition(b'?')[0])
            candidates=[]
            for item in self.reserved(host):
                rule=item.route
                prefix=rule['prefix'].encode()
                if path==prefix or (not rule['exact'] and (prefix==b'/' or path.startswith(prefix+b'/'))):
                    candidates.append(((len(prefix),rule['exact']),item))
            if not candidates:
                raise Refused(404)
            best=max(k for k,_ in candidates)
            matches=[i for k,i in candidates if k==best]
            if len(matches)!=1 or matches[0] not in snapshot or matches[0].route['network']!=network:
                raise Refused(421)
            self.pending.discard(task)
            await matches[0].handle(reader,writer,parsed)
        except Refused as exc:
            writer.write(f'HTTP/1.1 {exc.status} Refused\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'.encode())
        except (OSError,ValueError,asyncio.TimeoutError):
            pass
        finally:
            self.pending.discard(task)
            writer.close()

    def reserved(self,host):
        return [s for s in self.fabric.routes.items.values()
                if s.key==self.key and s.c['host']==host]

DEFAULT=dict(network='default',prefix='/',exact=False,algorithm='round-robin',weight=1,
             servers=[],parent='',public_port=0,dispatch='dedicated',recovery=1,interval=30,sticky=0,draining=[])


class Pool:
    def __init__(self, item, route, private):
        _shape(route,set(DEFAULT))
        identifier(route['network'])
        require(type(route['exact']) is bool and re.fullmatch(r'/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)?',route['prefix'])
                and len(route['prefix'])<=512 and not set(route['prefix'].split('/'))&{'.','..'},'Choose an unambiguous HTTP path.')
        require(type(route['public_port']) is int and 0<=route['public_port']<=65535,'Invalid public port.')
        for key,lo,hi in [('recovery',1,10),('interval',5,3600),('sticky',0,3600)]:
            require(type(route[key]) is int and lo<=route[key]<=hi,'Invalid health or affinity interval.')
        mode=route['dispatch']
        require(mode=='dedicated' or (mode in ('sni','source') and item.c['kind']=='tcp'),
                'Use TCP for source or ClientHello dispatch.')
        if mode=='source':
            require(item.sources and all(any(n.subnet_of(p) for p in private) for n in item.sources),
                    'Use an explicit private network for source routing.')
        require(route['algorithm'] in ('round-robin','weighted','primary','least'),'Unknown pool algorithm.')
        if route['parent']:
            identifier(route['parent'])
            require(item.c['kind']=='rdudp','Only RD UDP can have a TCP parent.')
        if item.c['kind']!='https':
            require(route['prefix']=='/' and not route['exact'],'HTTP routing requires HTTPS.')
        require(type(route['servers']) is list and len(route['servers'])<=15,'Limit the pool to 16 servers.')
        require(not route['servers'] or item.c['kind'] in ('https','tls'),'Use a dedicated backend for pass-through.')
        require(type(route['draining']) is list and (not route['draining'] or route['servers']) and
                all(type(i) is int and 0<=i<=len(route['servers']) for i in route['draining']),
                'Review draining backend selection.')
        self.nodes=[]
        self.turn=0
        self.algorithm=route['algorithm']
        self.sticky=route['sticky']
        self.affinity={}
        for b in [dict(address=item.c['address'],port=item.c['upstream'],weight=route['weight']),*route['servers']]:
            _shape(b,{'address','port','weight'})
            require(type(b['address']) is str and any(ipaddress.IPv4Address(b['address']) in n for n in private)
                    and b['address']!=item.bind and type(b['port']) is int and 1<=b['port']<=65535
                    and type(b['weight']) is int and 1<=b['weight']<=100,'Invalid private backend, port or weight.')
            require(not any((s['address'],s['port'])==(b['address'],b['port']) for s in self.nodes),'Duplicate backend.')
            self.nodes.append(dict(b,healthy=None,checked=None,latency=None,requests=0,active=0,successes=0,draining=len(self.nodes) in route["draining"]))

    def select(self, weighted, peer=None):
        import time
        healthy=[n for n in self.nodes if n['healthy'] and not n.get('draining')]
        if not healthy:
            raise Refused(503)
        now=time.monotonic()
        node,until=self.affinity.get(peer,(None,0))
        if not node or node not in healthy or until<=now:
            if self.algorithm=='primary':
                node=healthy[0]
            elif self.algorithm=='least':
                node=min(healthy,key=lambda s:(s['active'],s['requests']))
            else:
                node=self.rotate(healthy,weighted)
        if peer and self.sticky:
            if len(self.affinity)>=4096:
                self.affinity.pop(next(iter(self.affinity)))
            self.affinity[peer]=node,now+self.sticky
        node['requests']+=1
        return node

    def rotate(self,available,weighted):
        if not available:
            raise Refused(503)
        pos=self.turn%sum(n['weight'] if weighted else 1 for n in available)
        self.turn+=1
        for node in available:
            pos-=node['weight'] if weighted else 1
            if pos<0:
                return node

class Buffer:
    def __init__(self,data):
        self.data=data

    def take(self,n):
        require(0<=n<=len(self.data),'Truncated ClientHello.')
        chunk,self.data=self.data[:n],self.data[n:]
        return chunk

    def number(self,n=2):
        return int.from_bytes(self.take(n),'big')

    def vector(self,n=2):
        return self.take(self.number(n))


def hostname(data):
    hello=Buffer(data)
    require(hello.number()==0x303,'Unsupported TLS version.')
    hello.take(32)
    require(len(hello.vector(1))<=32,'Invalid session ID.')
    suites=hello.vector()
    require(suites and len(suites)%2==0 and hello.vector(1)==bytes([0]),'Invalid cipher or compression list.')
    extensions=Buffer(hello.vector())
    require(not hello.data,'Invalid extension length.')
    seen=set()
    host=None
    while extensions.data:
        kind=extensions.number()
        require(kind not in seen and kind!=0xfe0d,'Duplicate extension or encrypted name.')
        seen.add(kind)
        value=Buffer(extensions.vector())
        if kind==0:
            names=Buffer(value.vector())
            require(not value.data and names.number(1)==0,'Invalid SNI.')
            host=names.vector().decode('ascii').lower()
            require(not names.data and len(host)<=253 and '.' in host and
                    all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
                        for part in host.split('.')),'Expected one DNS name.')
    require(host,'Missing SNI.')
    return host


async def client_hello(reader):
    raw=bytearray()
    message=bytearray()
    for _ in range(8):
        header=await reader.readexactly(5)
        length=int.from_bytes(header[3:],'big')
        require(header[:2]==bytes([22,3]) and header[2] in (1,2,3) and
                0<length<=16384 and len(message)+length<=32768,'Unsupported TLS record.')
        payload=await reader.readexactly(length)
        raw.extend(header+payload)
        message.extend(payload)
        if len(message)>=4:
            size=int.from_bytes(message[1:4],'big')+4
            require(message[0]==1 and len(message)<=size<=32768,'Expected one bounded ClientHello.')
            if len(message)==size:
                return hostname(bytes(message[4:])),bytes(raw)
    raise Invalid('ClientHello fragment limit reached.')


class StreamFrontend(Frontend):
    async def attach(self,item):
        if not self.server:
            self.server=await asyncio.start_server(self.accept,sock=binding(item),limit=32768)
        self.members.add(item)
        item.server=self.server

    async def accept(self,reader,writer):
        if len(self.pending)>=128 or not self.members:
            writer.close()
            return
        task=asyncio.current_task()
        self.pending.add(task)
        try:
            ip=ipaddress.IPv4Address(writer.get_extra_info('peername')[0])
            members=frozenset(self.members)
            options=[i for i in members if any(ip in n for n in i.sources)]
            if not options:
                return
            raw=b''
            if options[0].route['dispatch']=='sni':
                name,raw=await asyncio.wait_for(client_hello(reader),5)
                options=[i for i in options if i.c['host']==name]
            if len(options)!=1 or self.members!=members:
                return
            self.pending.discard(task)
            await options[0].handle(reader,writer,initial=raw)
        except (Invalid,ValueError,asyncio.IncompleteReadError,OSError,asyncio.TimeoutError):
            pass
        finally:
            self.pending.discard(task)
            writer.close()
