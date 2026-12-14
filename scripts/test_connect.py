"""Offline Agit8or Connect acceptance. Synthetic peers, no private key on disk."""
import base64
import json
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab_support import Account, save
from pr0tect import connect
from pr0tect.__main__ import arguments, execute
from pr0tect.lab import HOST, profile
from pr0tect.profile import Invalid
from pr0tect.publisher import public
from pr0tect.store import digest, utcnow


class ConnectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.site = Account(self.root / 'north')
        ctx = self.site.open()
        self.inv = ctx.__enter__()
        self.addCleanup(ctx.__exit__,None,None,None)
        save(self.inv,profile(HOST,8443))
        self.key = Ed25519PrivateKey.generate()
        self.conn = str(uuid4())
        self.config = dict(connection=self.conn,sender=str(uuid4()),receiver=str(uuid4()),
                           grant='org-1',public_key=public(self.key),events=list(connect.ALERTS))
        self.now = int(utcnow().timestamp())
        self.kid = connect.bind(self.inv,'portal',self.config)['kid']

    def packet(self, *, ts=None, **changes):
        event = str(uuid4())
        sender = self.config['sender']
        env = dict(id=event,sender=sender,origin=sender,version=1,tenant='org-1',hops=0,
                   type='alert.raised',correlation_id=event,causation_id='',idempotency_key=event,
                   occurred_at=self.now-10,data=dict(alert_id='a-1',severity='high'))
        env.update(changes)
        body = json.dumps(env,sort_keys=True,separators=(',',':')).encode()
        ts = str(ts or self.now)
        msg = '\n'.join(['agit8or-connect-event-v1',self.conn,env['id'],ts,sender,
                         self.config['receiver'],digest(body)])
        sig = base64.urlsafe_b64encode(self.key.sign(msg.encode())).decode().rstrip('=')
        return {'Agit8or-Connection':self.conn,'Agit8or-Key-Id':self.kid,'Agit8or-Event-Id':env['id'],
                'Agit8or-Timestamp':ts,'Agit8or-Signature':sig},body

    def submit(self, packet):
        return connect.receive(self.inv,self.conn,*packet)['status']

    def test_sdk_scope_and_revocation(self):
        from types import SimpleNamespace as Obj
        from pr0tect.paired import EventBridge,PUBLISH
        key = Ed25519PrivateKey.generate()
        self.conn,self.key = str(uuid4()),key
        self.kid = connect.thumbprint(key.public_key().public_bytes_raw())
        grant = Obj(active=True,connection_id=self.conn,remote_tenant_id='org-1',
                    local_tenant='atlas',scopes=(PUBLISH,))
        remote = Obj(role='responder',id=self.conn,state='active',sas='1234-5678',
                     inbound_scopes=[PUBLISH],outbound_scopes=[],remote_keys={self.kid:key.public_key()},
                     remote_installation=self.config['sender'])
        receiver = Obj(connections={self.conn:remote},installation_id=self.config['receiver'],
                       grants=Obj(resolve=lambda *args:grant),kill_switch=False)
        def pair():
            return EventBridge(self.inv,'portal',receiver,self.conn,'org-1',remote.sas)
        with patch.object(grant,'local_tenant','harbor'),self.assertRaises(Invalid):
            pair()
        with patch.object(remote,'inbound_scopes',[PUBLISH,'tickets:write']),self.assertRaises(Invalid):
            pair()
        bridge = pair()
        packet = self.packet()
        with self.assertRaises(Invalid):
            self.submit(packet)
        for obj,attr,value in [(grant,'active',False),(receiver,'kill_switch',True),
                               (remote,'state','revoked'),(remote,'outbound_scopes',['devices:read']),
                               (remote,'remote_keys',{})]:
            with patch.object(obj,attr,value),self.assertRaises(Invalid):
                bridge.receive(*packet)
        self.assertEqual(bridge.receive(*packet)['status'],'accepted')
        with self.site.open() as inv:
            resumed = EventBridge(inv,'portal',receiver,self.conn,'org-1',remote.sas,resume=True)
            self.assertEqual(resumed.receive(*packet)['status'],'duplicate')
        connect.revoke(self.inv,self.conn)
        with self.assertRaises(Invalid):
            bridge.receive(*self.packet())

    def test_customer_plan(self):
        from pr0tect.clientst0r import plan,route
        scope = self.inv,'portal',self.conn
        approval = route(*scope,42)['approval']
        with self.assertRaises(Invalid):
            route(*scope,43,approval)
        route(*scope,42,approval)
        with self.assertRaises(Invalid):
            route(*scope,42,approval)
        for i,kind in enumerate(('raised','raised','updated','resolved','raised')):
            packet = self.packet(type='alert.'+kind,occurred_at=self.now-9+i)
            self.assertEqual(self.submit(packet),'accepted')
            self.assertEqual(self.submit(packet),'duplicate')
        with self.site.open() as inv:
            result = execute(arguments(['customer-plan',self.conn]),inv)
        steps = result['steps']
        self.assertEqual(result['organization'],42)
        self.assertEqual([s['kind'] for s in steps],['open','update','update','recovery_note','reopen'])
        self.assertEqual(len({s['incident'] for s in steps}),1)
        self.assertNotIn('a-1',json.dumps([s['incident'] for s in steps]))
        self.assertEqual(plan(self.inv,self.conn,steps[2]['seq'])['steps'],steps[3:])
        self.submit(self.packet(data=dict(alert_id='second',severity='medium')))
        self.assertNotEqual(plan(self.inv,self.conn)['steps'][-1]['incident'],steps[0]['incident'])
        connect.revoke(self.inv,self.conn)
        with self.assertRaises(Invalid):
            plan(self.inv,self.conn)

    def test_customer_plan_atomicity(self):
        import sqlite3
        from pr0tect.clientst0r import plan,route
        scope = self.inv,'portal',self.conn
        route(*scope,3,route(*scope,3)['approval'])
        db = self.inv._db
        db.execute("""CREATE TRIGGER stop_plan BEFORE INSERT ON customer_steps
                      BEGIN SELECT RAISE(ABORT,'test'); END""")
        packet = self.packet()
        with self.assertRaises(sqlite3.IntegrityError):
            self.submit(packet)
        db.execute('DROP TRIGGER stop_plan')
        self.assertEqual(self.submit(packet),'accepted')
        self.assertEqual([s['kind'] for s in plan(self.inv,self.conn)['steps']],['open'])

    def test_lifecycle_reopen_idempotency_and_recovery(self):
        packet = self.packet()
        self.assertEqual(self.submit(packet),'accepted')
        with self.site.open() as inv:
            self.assertEqual(connect.receive(inv,self.conn,*packet),dict(status='duplicate'))
        self.submit(self.packet(type='alert.updated',occurred_at=self.now-5))
        self.submit(self.packet(type='alert.resolved',occurred_at=self.now))
        with self.assertRaises(Invalid):
            self.submit(self.packet())
        rows = connect.status(self.inv,'portal')['results']
        self.assertEqual([(r['state'],r['updates']) for r in rows],[('recovered',3)])
        self.assertNotIn(self.config['public_key'],str(rows))

    def test_wrong_scope_no_dedupe_poisoning(self):
        good = self.packet()
        eid = good[0]['Agit8or-Event-Id']
        for change in [dict(tenant='other'),dict(type='inventory'),dict(sender=str(uuid4())),
                       dict(version=True),dict(hops=1),dict(data={'secret':'forbidden'}),
                       dict(ts=self.now-130),dict(ts=self.now+130),dict(type='alert.updated')]:
            with self.assertRaises(Invalid):
                self.submit(self.packet(id=eid,idempotency_key=eid,**change))
        self.assertEqual(self.submit(good),'accepted')
        with self.assertRaises(Invalid):
            self.submit(self.packet(id=eid,idempotency_key=eid,occurred_at=self.now))

    def test_signature_and_headers(self):
        h,b = self.packet()
        for candidate in [(h,b+b' '),(h,b'x'*8193),(dict(h,**{'agit8or-timestamp':'1'}),b),
                          (dict(h,**{'Agit8or-Key-Id':'other'}),b), (h,self.packet()[1])]:
            with self.assertRaises(Invalid):
                self.submit(candidate)
        self.assertEqual(self.submit(self.packet(hops=4)),'ignored_loop')
        self.assertEqual(self.submit(self.packet(origin=self.config['receiver'])),'ignored_loop')
        self.assertEqual(self.submit((h,b)),'accepted')

    def test_service_permissions_revocation_and_reuse(self):
        with self.assertRaises(Invalid):
            connect.bind(self.inv,'portal',dict(self.config,connection=str(uuid4())))
        with self.assertRaises(Invalid):
            connect.status(self.inv,'missing')
        with self.assertRaises(Invalid):
            connect.receive(self.inv,str(uuid4()),*self.packet())
        self.inv._db.execute("UPDATE operators SET enabled=0")
        self.inv._db.commit()
        with self.assertRaises(Invalid):
            self.submit(self.packet())

    def test_local_and_peer_revoke(self):
        for kind in ('connect.test','connect.connection.revoked'):
            result = self.submit(self.packet(type=kind,tenant='',data={}))
        self.assertEqual(result,'revoked')
        with self.site.open() as inv:
            with self.assertRaises(Invalid):
                connect.receive(inv,self.conn,*self.packet())
            with self.assertRaises(Invalid):
                connect.bind(inv,'portal',self.config)

    def test_two_workspaces_and_cli(self):
        h,b = self.packet()
        headers,body = self.root/'headers',self.root/'body'
        headers.write_text(json.dumps(h))
        body.write_bytes(b)
        cmd = arguments(['connect-receive',self.conn,str(headers),str(body)])
        with Account(self.root/'south','other').open() as inv, self.assertRaises(Invalid):
            execute(cmd,inv)
        self.assertEqual(execute(cmd,self.inv)['status'],'accepted')
        execute(arguments(['connect-revoke',self.conn]),self.inv)
        with self.assertRaises(Invalid):
            execute(cmd,self.inv)

    def test_reference_webhook(self):
        # Public conformance data, agit8or-connect 88c874e, test-vectors/webhooks.json.
        v = VECTOR
        pub = base64.urlsafe_b64decode('DGKe1jXJyl7s9ci8QUasHdXqiwm1qFDJfORPf-3XWek=')
        cfg = dict(connection=v['connection_id'],sender=v['sender'],receiver=v['receiver'],
                   public_key=pub.hex(),grant='org-1',events=['alert.raised'])
        with patch('pr0tect.connect.utcnow',return_value=datetime.fromtimestamp(v['now'],timezone.utc)):
            connect.bind(self.inv,'portal',cfg)
            r = connect.receive(self.inv,cfg['connection'],v['headers'],v['body_utf8'].encode())
            self.assertEqual(r['condition'],'a-1')


VECTOR = {'body_utf8': '{"causation_id":"","correlation_id":"77777777-7777-4777-8777-777777777777","data":{"alert_id":"a-1","severity":"high"},"hops":0,"id":"77777777-7777-4777-8777-777777777777","idempotency_key":"77777777-7777-4777-8777-777777777777","occurred_at":1767225600,"origin":"11111111-1111-4111-8111-111111111111","sender":"11111111-1111-4111-8111-111111111111","tenant":"org-1","type":"alert.raised","version":1}',
 'connection_id': '66666666-6666-4666-8666-666666666666',
 'headers': {'Agit8or-Connection': '66666666-6666-4666-8666-666666666666',
             'Agit8or-Event-Id': '77777777-7777-4777-8777-777777777777',
             'Agit8or-Key-Id': 'PYaBr5K5adpRVgVznHunWEovRNbXMBZVAK-AKdqE1ys',
             'Agit8or-Signature': 's-r6_Metbdah66gu0cvG8ErNaLN6PeThxw3SFPE0NustM1VmM_inJ9EBKrX2jwqPAmr5jZ2KDyOzHxl9mrtWCQ',
             'Agit8or-Timestamp': '1767225600',
             'Content-Type': 'application/json'},
 'now': 1767225600,
 'receiver': '22222222-2222-4222-8222-222222222222',
 'sender': '11111111-1111-4111-8111-111111111111'}
