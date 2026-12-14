import asyncio
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account,save
from pr0tect import tls_delivery as lab
from pr0tect.access import Login
from pr0tect.lab import profile,HOST
from pr0tect.profile import Invalid
from pr0tect.store import open_inventory,utcnow


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))/'atlas'
        self.inv = self.enterContext(Account(self.root).open())
        for kind in lab.MODES:
            doc = json.loads(profile(HOST,8443))
            doc.update(service=kind,hostname=kind+'.test')
            save(self.inv,json.dumps(doc).encode())

    async def test_modes(self):
        for kind,mode in lab.MODES.items():
            delivery = lab.Delivery(self.inv,kind,kind,'client-one')
            preview = delivery.preview()
            self.assertFalse(preview['verified'])
            item = delivery.release(preview['approval'])
            with self.assertRaises(Invalid):
                delivery.release(preview['approval'])
            result = await lab.verify(item)
            self.assertTrue(result['verified'] and result['mutual'])
            self.assertEqual(result['mode'],mode)
            self.assertNotIn('PRIVATE KEY',json.dumps([preview,result,self.inv.events(kind)]))

    async def test_approval(self):
        delivery = lab.Delivery(self.inv,'https','https','client-one')
        old = delivery.preview()
        fresh = delivery.preview()
        with self.assertRaises(Invalid):
            delivery.release(old['approval'])
        with patch.object(lab,'utcnow',return_value=utcnow()+timedelta(minutes=6)),self.assertRaises(Invalid):
            delivery.release(fresh['approval'])
        doc = self.inv.show('https')['profile']
        save(self.inv,json.dumps(dict(doc,owner='new')).encode(),1)
        with self.assertRaises(Invalid):
            delivery.release(fresh['approval'])
        viewer = Login('atlas','reader','a disposable lab viewer password')
        self.inv.add_viewer(viewer)
        with open_inventory(self.root,viewer) as inv,self.assertRaises(Invalid):
            lab.Delivery(inv,'https','https','client-one')
        with self.assertRaises(Invalid):
            lab.Delivery(self.inv,'https','rdp','client-one')

    async def test_wrong_client(self):
        for kind in lab.MODES:
            delivery = lab.Delivery(self.inv,kind,kind,'client-one')
            with patch.object(lab,'_issue',wraps=lab._issue) as issue:
                preview = delivery.preview()
                issuer = issue.call_args.kwargs['issuer']
            other = lab._issue(utcnow(),'other',issuer=issuer,hostname='other.test',client=True)
            item = delivery.release(preview['approval'])
            with self.assertRaises(Invalid):
                await lab.verify(replace(item,client=lab._context(issuer[0],other)))
            with self.assertRaises(Invalid):
                await lab.verify(replace(item,server_pin='0'*64))
