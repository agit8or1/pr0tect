import asyncio
import unittest
import tempfile
from pathlib import Path
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lab_support import Account
from pr0tect.identity_gate import CLIENT, Gate, message
from pr0tect.identity_demo import demo
from pr0tect.store import open_inventory
from pr0tect.profile import Invalid


class IdentityTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.now = 0
        self.gate = Gate('atlas','portal',self.key.public_key(),clock=lambda:self.now)
        self.peer = ('127.0.0.1',12345)

    async def attempt(self,*,signer=None,mutate=False,**fields):
        async def provider(peer,request):
            event = dict(request,subject='alpha',result='mfa',client=CLIENT)
            event.update(fields)
            sig = (signer or self.key).sign(message(event))
            if mutate:
                event['result']='mfa'
            return event,sig
        return await self.gate.authorize(self.peer,provider)

    async def test_replay_and_scope(self):
        captured = []
        async def provider(peer,request):
            if not captured:
                event = dict(request,subject='alpha',client=CLIENT,result='mfa')
                captured.append((event,self.key.sign(message(event))))
            return captured[0]
        self.assertTrue(await self.gate.authorize(self.peer,provider))
        self.assertFalse(await self.gate.authorize(self.peer,provider))
        for field in [dict(tenant='harbor'),dict(service='other'),dict(challenge='old'),
                      dict(signer=Ed25519PrivateKey.generate()),dict(mutate=True,result='failed'),
                      dict(client='unknown'),dict(extra='unexpected')]:
            self.assertFalse(await self.attempt(**field))
        self.assertEqual(self.gate.preview('alpha')['recent_failures'],0)

    async def test_time_and_failures(self):
        for _ in range(2):
            self.assertFalse(await self.attempt(result='failed'))
        self.now = 60
        self.assertFalse(await self.attempt(result='failed'))
        self.assertEqual(self.gate.preview('alpha')['recent_failures'],1)
        self.assertTrue(await self.attempt())
        self.assertEqual(self.gate.preview('alpha')['recent_failures'],0)
        self.assertFalse(await self.attempt(result='single'))
        async def late(peer,request):
            self.now += 4
            event = dict(request,subject='alpha',client=CLIENT,result='mfa')
            return event,self.key.sign(message(event))
        self.assertFalse(await self.gate.authorize(self.peer,late))

    async def test_shared_address(self):
        self.assertFalse(any(await asyncio.gather(*(self.attempt(result='failed') for _ in range(3)))))
        self.assertNotIn('alpha',repr(self.gate.restricted))
        self.assertEqual(self.gate.preview('alpha')['restricted_seconds'],120)
        self.assertTrue(await self.attempt(subject='beta'))
        self.now = 119
        self.assertFalse(await self.attempt())
        self.now = 120
        self.assertTrue(await self.attempt())

    async def test_workspace_mfa_boundary(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        with tempfile.TemporaryDirectory() as tmp:
            account = Account(Path(tmp)/'inventory')
            with account.credentials() as login:
                async def provider(peer,request):
                    result = 'failed'
                    try:
                        with open_inventory(account.path,current) as inv:
                            inv.require(admin=True)
                            result = 'mfa'
                    except Invalid:
                        pass
                    event = dict(request,subject=current.name,client=CLIENT,result=result)
                    return event,self.key.sign(message(event))
                for current,expected in [(replace(login,code=''),False),(login,True),(login,False)]:
                    self.assertEqual(await self.gate.authorize(self.peer,provider),expected)
                self.assertNotIn(login.password,repr(vars(self.gate)))

    async def test_loopback(self):
        self.assertEqual((await demo())['origin_connections'],2)
