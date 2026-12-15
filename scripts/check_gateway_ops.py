"""Disposable origin and native workers. No connection to deployed services."""
import asyncio
import json
from pathlib import Path
import time
from types import SimpleNamespace
from unittest.mock import patch

from playwright.async_api import async_playwright, expect
from pr0tect import managed
from test_live import LiveProtection


async def observe(case,output):
    inputs = [
        ('Normal','/',False),('Search','/search?q=books',False),
        ('False positive','/help?topic=selecting+a+table',False),
        ('XSS','/?q=%3Cscript%3Ealert(1)%3C/script%3E',True),
        ('SQL injection','/?q=%27%20OR%20%271%27=%271',True),
        ('LFI','/?q=../../etc/passwd',True),
        ('Directory traversal','/../private',True),
        ('Double encoding','/a%252fb',True),
        ('Malformed encoding','/%zz',True),
        ('Unicode','/caf%C3%A9',False),
        ('RFI','/?file=http://example.invalid/test?',True),
        ('SSRF indicator','/?next=http://example.invalid/',None),
        ('Template syntax','/?value=%7B%7B7*7%7D%7D',None),
        ('Command marker','/?q=%3B%20echo%20sample',True),
        ('Request splitting','/?q=%0D%0AHeader%3Avalue',True),
        ('Cookie','/',False,'Cookie: preference=dark'),
        ('Header override','/',True,'X-Original-URL: /ignored'),
        ('Compressed header','/',True,'Content-Encoding: gzip'),
        ('Oversized declaration','/',True,'Content-Length: 1048577'),
        ('HTTP framing','/',True,'Content-Length: bad'),
        ('Invalid content type','/',True,'Content-Type: invalid'),
        ('Chunked POST','/',False,'Transfer-Encoding: chunked\r\nContent-Type: application/json',b'2\r\n{}\r\n0\r\n\r\n'),
        ('Chunked GET','/',True,'Transfer-Encoding: chunked',b'0\r\n\r\n'),
        ('JSON parser','/',True,'Content-Type: application/json',b'{'),
        ('Multipart','/',True,'Content-Type: multipart/form-data',b'incomplete'),
        ('JSON text','/',False,'Content-Type: application/json',b'{"note":"ordinary"}'),
        ('Duplicate framing','/',True,'Content-Length: 0\r\nContent-Length: 0'),
        ('Conflicting framing','/',True,'Transfer-Encoding: chunked\r\nContent-Length: 0'),
        ('XML parser','/',None,'Content-Type: application/xml',b'<sample>'),
        ('XML declaration','/',None,'Content-Type: application/xml',b'<!DOCTYPE sample><sample/>'),
        ('Authentication header','/',False,'Authorization: Bearer synthetic-private'),
        ('Source quota','/',True,'X-Forwarded-For: 192.0.2.1'),
    ]
    rows = []
    for number,(category,target,expected,*extra) in enumerate(inputs,1):
        if category=='Source quota':
            service = case.routes.items['portal']
            service.clients['127.0.0.1'] = (time.monotonic()+60,service.c['rate'])
        header = extra[0] if extra else ''
        body = extra[1] if len(extra)>1 else b''
        method = 'POST' if body and category!='Chunked GET' else 'GET'
        raw = f'{method} {target} HTTP/1.1\r\nHost: app.example\r\nUser-Agent: client\r\nAccept: */*\r\n'
        if header:
            raw += header+'\r\n'
        if method=='POST' and 'chunked' not in header:
            raw += f'Content-Length: {len(body)}\r\n'
        before = len(case.received)
        start = time.perf_counter()
        reply = await case.send(raw.encode()+b'\r\n'+body)
        elapsed = round((time.perf_counter()-start)*1000,2)
        status = int(reply.split()[1])
        event = case.routes.activity.events[0]
        reached = len(case.received)>before
        decision = event['result']
        outcome = ('observe' if expected is None else 'block' if expected else 'forward')
        passed = (not reached and decision=='blocked' and 400<=status<500 if expected else
                  reached and decision=='forwarded' and status==200)
        rows.append(dict(test=f'HTTPS-{number:02}',category=category,expected=outcome,
                         actual=decision,origin=reached,status=status,ms=elapsed,
                         inspection='worker returned' if 'ids' in event else 'not completed',
                         ids=event.get('ids'),reason=event['reason'],
                         verdict='unscored' if expected is None else 'pass' if passed else
                         'false negative' if expected and reached else 'false positive' if not expected and not reached else 'error'))
    (output/'validation.json').write_text(json.dumps(rows,indent=2)+'\n')
    print([(r['category'],r['verdict'],r['status']) for r in rows if r['verdict']!='pass'],flush=True)


async def browser(app,output):
    async with async_playwright() as pw:
        chromium = await pw.chromium.launch()
        page = await chromium.new_page()
        errors = []
        page.on('pageerror',lambda e:errors.append(str(e)))
        async def handle(route):
            req = route.request
            assert req.url.startswith(app.url+'/')
            if req.url.endswith('/api/security/activity'):
                return await route.fulfill(content_type='application/json',body='{}')
            head = SimpleNamespace(target=req.url[len(app.url):].encode(),method=req.method.encode(),
                                   headers=[(k.encode(),v.encode()) for k,v in req.headers.items()])
            kind,body = await app.route(SimpleNamespace(head=head,operator='test',body=req.post_data_buffer or b''))
            await route.fulfill(content_type=kind,body=body)
        await page.route('**/*',handle)
        app.ops.hardware()
        await page.goto(app.url+'/')
        page.set_default_timeout(5000)
        for w,h in [(1920,1080),(1600,900),(1366,768),(1280,720),(390,740)]:
            await page.set_viewport_size(dict(width=w,height=h))
            await page.locator('.opsHead').wait_for()
            dims = await page.evaluate('[document.documentElement.scrollWidth,document.documentElement.scrollHeight]')
            print(w,h,dims,flush=True)
            if w>390:
                await page.screenshot(path=output/f'dashboard-{w}x{h}.png')
                assert dims[1]<=h
            assert dims[0]<=w
        await page.set_viewport_size(dict(width=1366,height=768))
        await expect(page.locator('.opsCards b').first).to_have_text(str(len(app.listeners.activity.events)))
        await expect(page.locator('.opsService')).to_contain_text('Blocking')
        for item in ['Category','Signature','Severity','Path','Service traffic','WAF latency','Source']:
            await page.select_option('#opsGroup',label=item)
            await page.locator('.opsRank').first.click()
            await expect(page.locator('dialog article').first).to_be_visible()
            await page.keyboard.press('Escape')
        await page.locator('.opsRank').first.click()
        await page.locator('[data-verdict="False positive"]').first.click()
        await expect(page.locator('.findingReview span').first).to_have_text('False positive')
        await page.keyboard.press('Escape')
        await page.locator('[data-action="reviews"]').click()
        await expect(page.locator('dialog')).to_contain_text('1 false positives')
        await page.locator('[data-verdict="Reopened"]').click()
        await expect(page.locator('.findingReview span')).to_have_text('Reopened')
        await page.keyboard.press('Escape')
        for value in [86400,604800,2592000,3600]:
            await page.locator(f'[data-action="range:{value}"]').click()
        for selector in ['.opsBin','.opsAlert','.opsService','.opsCard','.opsFoot button']:
            await page.locator(selector).first.click()
            await expect(page.locator('dialog')).to_be_visible()
            await page.keyboard.press('Escape')
        await page.locator('.opsHead').wait_for()
        assert await page.locator('.opsBin i.blocked').first.evaluate('e=>e.getBoundingClientRect().width>0')
        await page.locator('[data-action="prefs:catalog"]').first.click()
        await expect(page.locator('.sigRow')).to_have_count(len(app.firewall.manifest['ids']))
        await page.fill('#filterSignatures','CVE-2014-6271')
        await expect(page.locator('.sigRow:visible').first).to_be_visible()
        await page.fill('#filterSignatures','')
        for key,value in [('sigSeverity','CRITICAL'),('sigPL','1'),('sigCategory','sqli')]:
            await page.select_option('#'+key,value)
            assert await page.locator('.sigRow:visible').count()>0
        for key in ['sigSeverity','sigPL','sigCategory']:
            await page.select_option('#'+key,'')
        await page.select_option('#sigState','Not loaded')
        await expect(page.locator('.sigRow:visible')).to_have_count(sum(not r['loaded'] for r in app.firewall.manifest['rows']))
        await page.locator('[data-action="prefs:rulesets"]').first.click()
        await page.select_option('#policyMode','monitor')
        await page.fill('#policyOutbound','4')
        await page.locator('[data-action="crs:policy"]').click()
        await page.locator('[data-action="crs:approve"]').wait_for(timeout=25000)
        page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept()))
        await page.locator('[data-action="crs:approve"]').click()
        await expect(page.locator('#toast')).to_contain_text('applied',timeout=25000)
        await page.locator('[data-action="dashboard"]').first.click()
        await expect(page.locator('.opsService')).to_contain_text('Monitoring only')
        assert app.firewall.pools['portal'].manifest['settings']['outbound']==4
        assert not errors,errors
        await chromium.close()


class Validation(LiveProtection):
    async def test_operations(self):
        output = Path('docs/gateway-evidence')
        output.mkdir(exist_ok=True)
        root = self.routes.folder
        with patch.object(managed,'configure'), patch.object(managed,'installed',return_value=None):
            app = managed.GatewayAdmin(root,root)
        app.listeners = self.routes
        app.url = 'https://gateway.example'
        self.routes.settings = app.settings
        self.routes.firewall = app.firewall
        self.addAsyncCleanup(app.firewall.close)
        await app.firewall.start()
        app.settings.load_catalog(manifest=app.firewall.manifest)
        self.http_only = True
        self.cfg['methods'] = 'GET HEAD POST'
        await self.enable()
        await observe(self,output)
        report = json.dumps(app.state())
        self.assertNotIn('synthetic-private',report)
        self.assertNotIn('preference=dark',report)
        self.assertNotIn('/search?',report)
        self.assertEqual(app.listeners.activity.events[0]['reason'],'Rate limit')
        await browser(app,output)
        self.assertTrue(all(r['verdict'] in ('pass','unscored') for r in
                            json.loads((output/'validation.json').read_text())))


if __name__=='__main__':
    import unittest
    unittest.main(defaultTest='Validation.test_operations')
