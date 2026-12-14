"""Run with the documented Agit8or Connect SDK checkout on PYTHONPATH."""
import tempfile
import unittest
from pathlib import Path
from time import time

from agit8or_connect import webhooks
from agit8or_connect.errors import ConnectError
from agit8or_connect.reference_peer import Network,ReferencePeer
from lab_support import Account,save
from pr0tect import connect
from pr0tect.lab import HOST,profile
from pr0tect.paired import EventBridge,PUBLISH
from pr0tect.profile import Invalid


class Pairing(unittest.TestCase):
    def test_receiver(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        inv = self.enterContext(Account(root/'inventory').open())
        save(inv,profile(HOST,8443))
        network = Network()
        a = ReferencePeer('https://sender.example.test',network,tenants={'org-1':'Synthetic'})
        b = ReferencePeer('https://receiver.example.test',network,tenants={'atlas':'Lab'})
        client = a.start_pairing(b.base,b.create_invitation(),requested_scopes=[PUBLISH],
                                 proposed_tenants=[dict(id='org-1',label='Synthetic')])
        peer = b.connections[b.requests[client.request_id]]
        def pair(code):
            return EventBridge(inv,'portal',b,peer.id,'org-1',code)
        with self.assertRaises(Invalid):
            pair(client.sas)
        b.approve(client.request_id,scopes=[PUBLISH],tenant_grants=[
            dict(remote_tenant='org-1',local_tenant='atlas',scopes=[PUBLISH])],requested_scopes=[])
        self.assertEqual(a.poll(client.id),'approved')
        a.accept(client.id,scopes=[])
        self.assertTrue(a.get_token(client.id,[PUBLISH])['access_token'])
        with self.assertRaises(ConnectError):
            a.get_token(client.id,['tickets:write'])
        with self.assertRaises(Invalid):
            pair('0000-0000' if client.sas!='0000-0000' else '1111-1111')
        self.assertEqual(client.sas,peer.sas)
        bridge = pair(client.sas)
        def packet(kind,tenant='org-1',offset=0):
            event = webhooks.envelope(event_type=kind,sender=a.installation_id,tenant=tenant,
                data=dict(alert_id='case-1',severity='high'),occurred_at=int(time())+offset)
            body = webhooks.body_of(event)
            headers = webhooks.sign(client.active_key()[1],connection_id=peer.id,event_id=event['id'],
                                    sender=a.installation_id,receiver=b.installation_id,body=body)
            return headers,body
        headers,body = packet('alert.raised')
        with self.assertRaises(Invalid):
            connect.receive(inv,peer.id,headers,body)
        for bad in (packet('alert.raised','org-2'),packet('alert.updated'),(headers,body+b' ')):
            with self.assertRaises(Invalid):
                bridge.receive(*bad)
        self.assertEqual(bridge.receive(headers,body)['state'],'open')
        self.assertEqual(bridge.receive(headers,body)['status'],'duplicate')
        self.assertEqual(bridge.receive(*packet('alert.resolved',offset=1))['state'],'recovered')
        b.revoke(peer.id)
        with self.assertRaises(Invalid):
            bridge.receive(*packet('alert.raised',offset=2))
        self.assertEqual(connect.status(inv,'portal')['results'][0]['updates'],2)
        print('SDK pairing, scoped token, signed delivery, deduplication, recovery and revocation passed')


if __name__=='__main__':
    unittest.main()
