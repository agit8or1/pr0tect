"""Single-selector high availability exercise for a pair of local monitor gateways."""
import asyncio
import http.client
import json
import sqlite3

from .lab import request
from .monitor import ruleset
from .profile import Invalid
from .relay import Relay, LOCAL
from .store import digest


def policy_id(gw):
    """Check loaded routes, current stored revisions and the approved monitor scope."""
    inv = gw.inventory
    inv.require(admin=True)
    policy = inv.show(gw.service,policy=True)
    profile = inv.show(gw.service)
    doc = policy['policy']
    monitor = gw.monitor
    if (gw.stage or gw.traffic.holds or gw.traffic.owner is None or gw.session_requests!=1
            or profile['revision']!=gw.revision or not profile['approved_sha256']
            or gw.host!=profile['profile']['hostname'] or gw.origin.geturl()!=profile['profile']['upstream']
            or policy['revision']!=monitor.revision or doc['mode']!='monitor'
            or monitor.custom or monitor.sources or monitor.service_rate or monitor.route_rates
            or monitor.routes!={r['path'].encode():r for r in doc['routes']}
            or monitor.rules!=ruleset()):
        raise Invalid('Node is outside the approved monitor configuration.')
    return digest(json.dumps([inv.tenant,gw.service,gw.host,doc,monitor.rules],
                             sort_keys=True,separators=(',',':')).encode())


class Pair(Relay):
    """Probe each eligible path before handing over any new client bytes."""
    def __init__(self,primary,secondary,approved):
        if primary[0] is secondary[0] or primary[1] is secondary[1]:
            raise Invalid('Two independent gateways and links are required.')
        for gw,link in (primary,secondary):
            if (policy_id(gw)!=approved or link.protocol!='tcp'
                    or link.target!=(LOCAL,gw.port) or not link.live):
                raise Invalid('Both paths must match initial approval.')
        super().__init__('tcp',primary[1].port,allow=[LOCAL],limit=16,idle=8)
        self.nodes = (primary,secondary)
        self.approved = approved

    async def _connect(self):
        for index,(gw,link) in enumerate(self.nodes):
            try:
                if policy_id(gw)!=self.approved:
                    raise Invalid('Policy changed.')
                port = link.port
                if not link.live or port==self.port or link.target!=(LOCAL,gw.port):
                    raise Invalid('Path changed.')
                async with asyncio.timeout(1.5):
                    reply = await asyncio.to_thread(request,port,gw.tls.public_root,'GET',
                                                    '/preview',None,{'Host':gw.host},gw.host,orderly=True)
                    if reply[0]!=200 or policy_id(gw)!=self.approved or not link.live:
                        raise Invalid('Path unavailable.')
                    reader,writer = await asyncio.open_connection(LOCAL,port)
                    try:
                        if policy_id(gw)!=self.approved or link.port!=port or not link.live:
                            raise Invalid('Node changed during selection.')
                    except BaseException:
                        writer.close()
                        raise
                self.stats['secondary' if index else 'primary'] += 1
                return reader,writer
            except (OSError,Invalid,sqlite3.Error,http.client.HTTPException):
                self.stats['ineligible'] += 1
        self.stats['unavailable'] += 1
        raise ConnectionError('No verified gateway path.')
