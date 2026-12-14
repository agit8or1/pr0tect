"""Per-connection identity decisions for a private TCP relay. No login material."""
import asyncio
import hashlib
import hmac
import json
import secrets
import time
from collections import Counter

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .profile import Invalid, _shape, identifier
from .relay import Relay

CLIENT = 'signed-mfa-v1'
FIELDS = {'tenant','service','challenge','subject','result','client'}


def message(event):
    _shape(event,FIELDS)
    if (not all(type(v) is str and len(v)<=64 for v in event.values())
            or event['result'] not in ('failed','single','mfa')):
        raise Invalid('Unsupported identity assertion.')
    identifier(event['subject'])
    return b'pr0tect/identity/v1\0'+json.dumps(event,sort_keys=True,separators=(',',':')).encode()


class Gate:
    """One tenant, one service, one pinned authority, one event loop."""
    def __init__(self,tenant,service,public_key,*,clock=time.monotonic):
        self.tenant = identifier(tenant)
        self.service = identifier(service)
        if not isinstance(public_key,Ed25519PublicKey):
            raise Invalid('Pin an identity provider verification key.')
        self.key = public_key
        self.clock = clock
        self.salt = secrets.token_bytes(32)
        self.failures = {}
        self.restricted = {}
        self.stats = Counter()

    def _subject(self,subject):
        return hmac.digest(self.salt,identifier(subject).encode(),hashlib.sha256)

    def preview(self,subject,client=CLIENT):
        """Read only. A preview can never be used as an admission token."""
        now = self.clock()
        key = self._subject(subject)
        remaining = max(0,self.restricted.get(key,0)-now)
        return dict(supported=client==CLIENT,requires_mfa=True,restricted_seconds=remaining,
                    recent_failures=sum(t>now-60 for t in self.failures.get(key,())),
                    scope='subject',blocks_address=False)

    def _consume(self,nonce,event,signature):
        if not isinstance(signature,bytes) or len(signature)!=64:
            raise Invalid('Missing identity signature.')
        self.key.verify(signature,message(event))
        if (event['tenant'],event['service'],event['challenge'])!=(self.tenant,self.service,nonce):
            raise Invalid('Mismatched identity assertion.')
        if event['client']!=CLIENT:
            return 'unsupported'
        now = self.clock()
        who = self._subject(event['subject'])
        self.restricted = {k:end for k,end in self.restricted.items() if end>now}
        self.failures = {k:times for k,times in self.failures.items() if times[-1]>now-60}
        if who in self.restricted:
            return 'restricted'
        if event['result']=='mfa':
            self.failures.pop(who,None)
            return 'admitted'
        if event['result']=='single':
            return 'mfa_required'
        if who not in self.failures and len(self.restricted)+len(self.failures)>=4096:
            return 'capacity'
        times = [t for t in self.failures.get(who,()) if t>now-60]+[now]
        if len(times)>=3:
            self.failures.pop(who,None)
            self.restricted[who] = now+120
            return 'restriction_started'
        self.failures[who] = times
        return 'failed'

    async def authorize(self,peer,provider):
        # Only the trusted adapter sees the connection tuple. Ignore client payloads.
        nonce = secrets.token_hex(32)
        deadline = self.clock()+3
        try:
            async with asyncio.timeout(3):
                event,signature = await provider(peer,dict(tenant=self.tenant,service=self.service,
                                                            challenge=nonce))
            if self.clock()>=deadline:
                raise Invalid('Expired identity assertion.')
            outcome = self._consume(nonce,event,signature)
        except (InvalidSignature,ValueError,TypeError,OSError,KeyError):
            outcome = 'unverified'
        self.stats[outcome] += 1
        return outcome=='admitted'


class IdentityRelay(Relay):
    def __init__(self,upstream,gate,provider,**options):
        super().__init__('tcp',upstream,**options)
        self.gate = gate
        self.provider = provider

    async def _stream(self,peer,reader,writer):
        try:
            if await self.gate.authorize(peer,self.provider):
                await super()._stream(peer,reader,writer)
        finally:
            writer.close()
