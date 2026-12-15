"""Explicit non-authenticating checks against one saved, trusted service."""
import asyncio
import time
import re
import h11
from .profile import Invalid, identifier, _shape
from .transport import Message, Refused

EXCHANGE = ('owa','autodiscover','Microsoft-Server-ActiveSync')


async def health(item, directory):
    req = Message(h11.Request(method='GET',target='/'+directory+'/healthcheck.htm',
                              headers=[('Host',item.c['host'])]), b'')
    started = time.monotonic()
    try:
        response = await asyncio.wait_for(item.web(req),6)
        status = response.head.status_code
    except (Refused, OSError, ValueError, h11.ProtocolError):
        status = None
    return dict(component=directory,http=status,accessible=status==200,
                milliseconds=round(1000*(time.monotonic()-started)))


async def report(routes, data):
    _shape(data,{'name','expected','build','client','product'})
    item = routes.items.get(identifier(data['name']))
    if not item or data['expected']!=item.version:
        raise Invalid('The service changed. Refresh and try again.')
    if not all(isinstance(data[k],str) and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,5}',data[k])
               for k in ('build','client')):
        raise Invalid('Use numeric server and client versions, including a dot.')
    service = item.c
    result = dict(service=service['name'],product=data['product'],server_build=data['build'],
                  client_version=data['client'],at=int(time.time()),running=bool(item.server))
    if data['product']=='exchange' and service['kind']=='https':
        result['checks'] = await asyncio.gather(*(health(item,d) for d in EXCHANGE))
        result['unverified'] = ['OWA authentication and message readback','Autodiscover settings',
                                'Initial and incremental synchronization','SMTP','Opaque transports']
    elif data['product']=='rd' and service['kind']=='tcp' and service['upstream']==443:
        await asyncio.wait_for(item.probe(),6)
        companion=any(c.server and c.c['kind']=='rdudp' and c.parent_for() is item for c in routes.items.values())
        result.update(tcp_origin_reachable=True,udp_companion_listening=companion,
                      unverified=['RD Gateway sign-in','Long session','Reconnect','UDP client path'],
                      excluded=['Desktop contents'])
    else:
        raise Invalid('Choose an HTTPS service for Exchange or a private TCP service on origin 443 for RD Gateway.')
    return result
