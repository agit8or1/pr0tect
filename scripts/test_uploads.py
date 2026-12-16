"""Local TLS receipts and optional ClamAV integration. No request is sent off the VM."""
import asyncio
import json
import os
import shutil
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pr0tect import managed
from pr0tect.profile import Invalid
from pr0tect.uploads import payloads,MAX_PARTS
import test_live


def multipart(content):
    return (b'--form\r\nContent-Disposition: form-data; name="file"; filename="test.txt"\r\n'
            b'Content-Type: application/octet-stream\r\n\r\n'+content+b'\r\n--form--\r\n')


FORM=b'multipart/form-data; boundary=form'


class Parts(unittest.TestCase):
    def test_boundaries(self):
        def parse(body,ctype=FORM):
            return payloads(SimpleNamespace(body=body,head=SimpleNamespace(headers=[(b'content-type',ctype)])))
        self.assertEqual(parse(b'ordinary',b'text/plain'),[b'ordinary'])
        self.assertEqual(parse(multipart(b'file'),b'multipart/form-data; boundary="form"'),[b'file'])
        for body in (b'bad',multipart(b'file')[:-4],multipart(b'file').replace(b'Content-Type',b'Content-Transfer-Encoding'),
                     multipart(b'file').replace(b'application/octet-stream',FORM),
                     multipart(b'file').split(b'--form--')[0]*(MAX_PARTS+1)+b'--form--'):
            with self.assertRaises(ValueError):
                parse(body)


class UploadGateway(unittest.IsolatedAsyncioTestCase):
    request=test_live.LiveProtection.request
    send=test_live.LiveProtection.send
    enable=test_live.LiveProtection.enable

    async def asyncSetUp(self):
        await test_live.LiveProtection.asyncSetUp(self)
        root=self.routes.folder
        with patch.object(managed,'configure'),patch.object(managed,'installed',return_value=None):
            self.app=managed.GatewayAdmin(root,root)
        self.app.listeners=self.routes
        self.routes.settings=self.app.settings
        self.routes.firewall=self.app.firewall
        self.addAsyncCleanup(self.app.firewall.close)
        await self.app.firewall.start()
        self.app.settings.load_catalog(manifest=self.app.firewall.manifest)
        self.http_only=True
        self.cfg['methods']='GET HEAD POST'
        await self.enable()
        self.scanner=self.app.intelligence.uploads
        self.addAsyncCleanup(self.scanner.close)

    async def post(self,body,ctype=b'application/octet-stream'):
        return await self.send(b'POST /documents HTTP/1.1\r\nHost: app.example\r\nUser-Agent: client\r\nAccept: */*\r\nContent-Type: '+
                               ctype+b'\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)

    async def test_unavailable_and_restart(self):
        from pr0tect.intelligence import binding
        sc=self.scanner
        with self.assertRaises(Invalid):
            sc.command(dict(action='block',service='portal'),'test')
        sc.config['services']['portal']=dict(mode='block',binding=binding(self.routes.items['portal']))
        sc.config['enabled']=True
        sc.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))/'absent'
        await sc.reload()
        self.assertTrue(sc.error)
        self.assertIsNone(sc.status()['worker'])
        self.assertIn(b'503',await self.post(b'ordinary'))
        self.assertIn(b'400',await self.post(b'incomplete',FORM))
        self.assertFalse(self.received)
        with self.assertRaises(Invalid):
            sc.command(dict(action='stop'),'test')
        with patch.object(self.app.intelligence,'save',side_effect=OSError):
            with self.assertRaises(OSError):
                sc.command(dict(action='off',service='portal'),'test')
        self.assertEqual(sc.config['services']['portal']['mode'],'block')
        sc.command(dict(action='off',service='portal'),'test')
        sc.command(dict(action='stop'),'test')
        self.assertFalse(sc.config['enabled'])

    @unittest.skipUnless(os.getenv('PR0TECT_AV_DB'),'Requires local signed ClamAV databases')
    async def test_official_databases(self):
        from pr0tect.intelligence import Intelligence
        sc=self.scanner
        sc.folder=Path(os.environ['PR0TECT_AV_DB'])
        sc.certs=Path(os.environ.get('PR0TECT_AV_CERTS','/etc/clamav/certs'))
        sc.command(dict(action='load'),'test')
        start=time.monotonic()
        await sc.reload()
        self.assertTrue(sc.ready,sc.error)
        print('Compiled',sc.manifest['signatures'],sc.manifest['engine'],round(time.monotonic()-start,2),
              next(line for line in Path(f'/proc/{sc.proc.pid}/status').read_text().splitlines() if line.startswith('VmRSS:')),flush=True)
        # Standard harmless EICAR antivirus test string, constructed only in this local test.
        control=b'X5O!P%@AP[4'+bytes([92])+b'PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        self.assertEqual(len(control),68)
        self.assertEqual(await sc.scan([control]),'detected')
        sc.command(dict(action='monitor',service='portal'),'test')
        self.assertIn(b'200 OK',await self.post(multipart(control),FORM))
        self.assertEqual(len(self.received),1)
        self.assertEqual(sc.stats['portal']['detected'],1)
        sc.command(dict(action='block',service='portal'),'test')
        restored=Intelligence(self.app,self.routes.folder)
        self.assertEqual(restored.uploads.status()['services']['portal']['mode'],'block')
        before=len(self.received)
        for body,ctype in [(control,b'application/octet-stream'),(multipart(control),FORM)]:
            self.assertIn(b'403',await self.post(body,ctype))
        self.assertEqual(len(self.received),before)
        self.assertEqual(sc.stats['portal']['detected'],3)
        self.assertEqual(sc.stats['portal']['denied'],2)
        self.assertIn(b'403',await self.post(b'ordinary text',b'text/plain'))
        self.assertEqual(self.routes.activity.events[0]['reason'],'WAF')
        self.assertEqual(self.routes.activity.events[0]['upload'],'clean')
        for body,ctype in [(b'{"ok":true}',b'application/json'),(multipart(b'ordinary file'),FORM)]:
            self.assertIn(b'200 OK',await self.post(body,ctype),(ctype,self.routes.activity.events[0]))
        self.assertEqual(len(self.received),before+2)
        self.assertNotIn('EICAR',json.dumps(list(self.routes.activity.events)))
        previous=sc.proc
        bad=Path(self.enterContext(tempfile.TemporaryDirectory()))
        for source in sc.folder.iterdir():
            if source.name.startswith('main-') and source.suffix=='.sign':
                (bad/source.name).write_bytes(b'unverified')
            elif source.suffix in ('.cvd','.sign'):
                shutil.copyfile(source,bad/source.name)
        await sc.reload(candidate=bad)
        self.assertIs(sc.proc,previous)
        self.assertTrue(sc.error)
        self.assertEqual(await sc.scan([control]),'detected')
        sc.folder=self.routes.folder/'missing'
        await sc.reload()
        self.assertIs(sc.proc,previous)
        self.assertTrue(sc.ready and sc.error)
        previous.kill()
        await previous.wait()
        self.assertIn(b'503',await self.post(b'ordinary'))
        self.assertEqual(len(self.received),before+2)
        print('Upload receipts',dict(sc.stats['portal']),flush=True)
