"""Join trusted SSH server decisions to active loopback streams without parsing SSH."""
import asyncio
import secrets

from .profile import Invalid
from .relay import LOCAL,Relay


class SSHMonitor(Relay):
    """The trusted host adapter supplies the server-side peer tuple at accept time."""
    def __init__(self,upstream,**policy):
        super().__init__('tcp',upstream,**policy)
        self.links = {}
        self.pending = {}

    async def _connect(self):
        reader,writer = await super()._connect()
        upstream_peer = writer.get_extra_info('sockname')
        task = asyncio.current_task()
        self.links[upstream_peer] = task
        def done(closed):
            if self.links.get(upstream_peer) is closed:
                del self.links[upstream_peer]
            if self.pending.pop(closed,None):
                self.stats['unknown'] += 1
        task.add_done_callback(done)
        self.pending[task] = secrets.token_hex(16)
        return reader,writer

    def reference(self,origin,peer):
        if (not self.live or origin!=self.target or not isinstance(peer,tuple) or len(peer)!=2
                or peer[0]!=LOCAL or type(peer[1]) is not int):
            raise Invalid('Unmatched SSH session.')
        task = self.links.get(peer)
        if (task is None or task.done() or task not in self.pending
                or task not in self.sessions.values()):
            raise Invalid('Unmatched SSH session.')
        return self.pending[task]

    def observe(self,origin,peer,reference,outcome):
        if (outcome not in ('authenticated','rejected') or type(reference) is not str
                or not reference.isascii() or not secrets.compare_digest(self.reference(origin,peer),reference)):
            raise Invalid('Unverified SSH outcome.')
        del self.pending[self.links[peer]]
        self.stats[outcome] += 1
        return dict(session=reference,outcome=outcome)
