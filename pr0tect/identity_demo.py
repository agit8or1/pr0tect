"""Isolated signed identity provider and TCP origin. No external adapters."""
import asyncio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .identity_gate import CLIENT, Gate, IdentityRelay, message
from .relay import LOCAL
from .profile import Invalid


async def demo():
    clock = [0]
    key = Ed25519PrivateKey.generate()
    gate = Gate('atlas','portal',key.public_key(),clock=lambda:clock[0])
    origin_count = 0

    async def origin(reader,writer):
        nonlocal origin_count
        origin_count += 1
        writer.write(b'accepted')
        await writer.drain()
        writer.close()

    async def provider(peer,request):
        event = dict(request,subject=subject,result=result,client=client)
        return event,key.sign(message(event))

    server = await asyncio.start_server(origin,LOCAL,0)
    async with server:
        relay = IdentityRelay(server.sockets[0].getsockname()[1],gate,provider,
                              allow=[LOCAL+'/32'],limit=4,idle=5)
        await relay.start()
        try:
            trials = [(0,'one','failed',CLIENT,False),(1,'one','failed',CLIENT,False),
                      (2,'one','failed',CLIENT,False),(3,'one','mfa',CLIENT,False),
                      (4,'two','mfa',CLIENT,True),(5,'two','single',CLIENT,False),
                      (6,'two','mfa','opaque',False),(121,'one','mfa',CLIENT,False),
                      (122,'one','mfa',CLIENT,True)]
            for second,subject,result,client,expected in trials:
                clock[0] = second
                preview = gate.preview(subject,client)
                if (preview['supported'] != (client==CLIENT)
                        or bool(preview['restricted_seconds'])!=(subject=='one' and 3<=second<122)):
                    raise Invalid('Access preview failed.')
                async with asyncio.timeout(5):
                    reader,writer = await asyncio.open_connection(LOCAL,relay.port)
                    try:
                        if await reader.read(8)!=(b'accepted' if expected else b''):
                            raise Invalid('Unexpected TCP admission.')
                    finally:
                        writer.close()
                        await writer.wait_closed()
            if origin_count!=2 or gate.stats!=dict(failed=2,restriction_started=1,restricted=2,
                                                    admitted=2,mfa_required=1,unsupported=1):
                raise Invalid('Identity exercise failed.')
            return dict(passed=True,connections=len(trials),origin_connections=origin_count,
                        outcomes=dict(gate.stats),shared_address_preserved=True,
                        simulated_recovery_seconds=120,provider='synthetic signed assertions')
        finally:
            await relay.close()
