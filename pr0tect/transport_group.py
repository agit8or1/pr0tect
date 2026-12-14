"""Bounded loopback TCP and UDP listeners with common startup and shutdown."""
import asyncio
import json

from .profile import MAX_BYTES, Invalid, _shape, _unique, identifier
from .relay import Relay
from .store import digest


class Group:
    def __init__(self, raw, tenant):
        if len(raw) > MAX_BYTES:
            raise Invalid('Transport plan exceeds 128 KiB.')
        try:
            doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            raise Invalid('Expected a UTF-8 transport plan with unique fields.') from None
        _shape(doc, {'version', 'tenant', 'listeners'})
        rows = doc['listeners']
        if (type(doc['version']) is not int or doc['version'] != 1 or
                identifier(doc['tenant']) != tenant or not isinstance(rows, list) or not 1 <= len(rows) <= 16):
            raise Invalid('Expected 1–16 listeners for this tenant and version 1.')
        self.sha256 = digest(raw)
        self.entries = {}
        binds = set()
        self.targets = set()
        for row in rows:
            _shape(row, {'name', 'protocol', 'port', 'upstream', 'allow', 'limit', 'idle'})
            name = identifier(row['name'])
            relay = Relay(row['protocol'], row['upstream'], allow=row['allow'],
                          limit=row['limit'], idle=row['idle'])
            port = row['port']
            if (name in self.entries or type(port) is not int or
                    (port and not 1024 <= port <= 65535) or (relay.protocol, port) in binds):
                raise Invalid('Invalid listener name, duplicate binding or port.')
            if port:
                binds.add((relay.protocol, port))
            self.targets.add((relay.protocol, row['upstream']))
            self.entries[name] = (relay, port)
        if binds & self.targets or sum(r.limit for r, _ in self.entries.values()) > 256:
            raise Invalid('Relay chaining or excessive aggregate capacity.')
        self.started = False

    async def start(self, inv):
        if self.started:
            raise Invalid('Already running.')
        inv.require(admin=True)
        self.started = True
        try:
            # No early traffic to an incomplete set if a later bind fails.
            for relay, port in self.entries.values():
                actual = await relay.start(port, paused=True)
                if (relay.protocol, actual) in self.targets:
                    raise Invalid('Automatic port conflicts with an upstream.')
            inv.require(admin=True)
            for relay, _ in self.entries.values():
                relay.live = True
        except BaseException:
            await self.close()
            raise

    async def close(self):
        for relay, _ in self.entries.values():
            relay.live = False
        await asyncio.gather(*(r.close() for r, _ in self.entries.values()))
        self.started = False

    def report(self):
        return dict(sha256=self.sha256, visibility='transport only', listeners={
            name: dict(protocol=r.protocol, port=getattr(r, 'port', port), listening=r.live,
                       active=len(r.sessions), counters=dict(r.stats))
            for name, (r, port) in self.entries.items()})


async def serve(inv, args):
    inv.require(admin=True)
    with args.file.open('rb') as stream:
        group = Group(stream.read(MAX_BYTES + 1), inv.tenant)
    if args.check:
        result = group.report()
        for name, (relay, _) in group.entries.items():
            result['listeners'][name].update(upstream=relay.target[1], limit=relay.limit,
                    idle=relay.idle, allow=[str(net) for net in relay.networks])
        return result
    if args.approve != group.sha256:
        raise Invalid('Review the current plan with --check and supply its SHA-256.')
    await group.start(inv)
    try:
        print(json.dumps(group.report()), flush=True)
        while True:
            await asyncio.sleep(1)
            inv.require(admin=True)
    finally:
        await group.close()
        print(json.dumps(group.report()), flush=True)
