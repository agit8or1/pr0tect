"""Trusted in-process bridge for already paired Agit8or SDK receivers. No network client."""
import hmac
import re

from . import connect
from .profile import Invalid, identifier

PUBLISH = 'events:publish'


def require(condition):
    if not condition:
        raise Invalid('Pairing not active or outside the approved event scope.')


class EventBridge:
    """The SDK host supplies the receiver, never accept it from event data."""
    def __init__(self,inv,service,receiver,connection,grant,comparison,*,resume=False):
        inv.require(admin=True)
        self.inv = inv
        self.receiver = receiver
        self.connection = connect._uuid(connection)
        self.grant = identifier(grant)
        self.service = identifier(service)
        require(isinstance(comparison,str) and re.fullmatch('[0-9]{4}-[0-9]{4}',comparison))
        self.comparison = comparison
        self.config = self._binding()
        if resume:
            with inv._write():
                row = connect._grant(inv,self.connection)
                require(inv._db.execute('SELECT 1 FROM connect_paired WHERE connection=?',
                                        (self.connection,)).fetchone())
                self.check(row)
        else:
            connect.bind(inv,service,self.config,paired=True)

    def _binding(self):
        b = self.receiver
        incoming = b.connections.get(self.connection)
        require(incoming and not b.kill_switch and incoming.role=='responder'
                and incoming.state=='active' and incoming.id==self.connection
                and hmac.compare_digest(incoming.sas,self.comparison))
        require(incoming.inbound_scopes==[PUBLISH] and not incoming.outbound_scopes)
        grant = b.grants.resolve(self.connection,self.grant)
        require(grant and grant.active and grant.connection_id==self.connection
                and grant.remote_tenant_id==self.grant and grant.local_tenant==self.inv.tenant
                and tuple(grant.scopes)==(PUBLISH,))
        require(len(incoming.remote_keys)==1)
        kid,key = next(iter(incoming.remote_keys.items()))
        raw = key.public_bytes_raw()
        require(connect.thumbprint(raw)==kid)
        return dict(connection=self.connection,sender=incoming.remote_installation,receiver=b.installation_id,
                    grant=self.grant,public_key=raw.hex(),events=['alert.raised','alert.resolved'])

    def check(self,row):
        current = self._binding()
        require(current==self.config and row['service']==self.service and row['pub']==current['public_key']
                and row['grant_id']==self.grant and row['connection']==self.connection
                and row['sender']==current['sender'] and row['receiver']==current['receiver'])

    def receive(self,headers,body):
        return connect.receive(self.inv,self.connection,headers,body,bridge=self)
