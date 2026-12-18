"""Disposable origin and native workers. No connection to deployed services."""
import asyncio
import os
import json
from pathlib import Path
import time
from types import SimpleNamespace
from unittest.mock import patch

from playwright.async_api import async_playwright, expect
from pr0tect import managed
from test_live import LiveProtection, free_port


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


async def browser(app,output,origin=None,client=None):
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
        if os.getenv('PR0TECT_CHECK_LIVE_KEV')=='1':
            await page.locator('nav [data-action="intel:overview"]').click()
            await page.locator('#workspaceLinks [data-action="intel:jobs"]').click()
            for name,job in app.intelligence.state['jobs'].items():
                job['paused']=name!='kev'
            loop=asyncio.create_task(app.intelligence.loop())
            try:
                await page.locator('[data-action="ti:run:kev"]').click()
                await expect(page.locator('#ti-state-kev')).to_contain_text('stored',timeout=45000)
                await expect(page.locator('#ti-state-kev')).to_contain_text('Scheduled',timeout=5000)
                print(await page.locator('#ti-state-kev').inner_text())
                print(await page.locator('#ti-times-kev').inner_text())
                assert app.intelligence.state['jobs']['kev']['last']
                assert app.intelligence.sources['kev']['count']>0
                assert not errors,errors
            finally:
                loop.cancel()
                await asyncio.gather(loop,return_exceptions=True)
            await chromium.close()
            return
        if not app.listeners.items:
            await page.set_viewport_size(dict(width=1280,height=720))
            await expect(page.locator('.opsHead')).to_contain_text('no HTTPS service running')
            await expect(page.locator('.coverageBar')).to_contain_text('Default workers')
            await expect(page.locator('[data-action="coverage:policy"] b')).to_have_text('0')
            await expect(page.locator('.scanCount b')).to_have_text('0')
            await expect(page.locator('.signatureSummary strong').first).to_have_text('0')
            await expect(page.locator('.intelCounts button').nth(3).locator('b')).to_have_text('0')
            await expect(page.locator('.intelCounts button').nth(4).locator('b')).to_have_text('0')
            await expect(page.locator('.intelSummary')).not_to_contain_text('Unknown')
            await expect(page.locator('.intelCounts')).to_contain_text('No HTTPS route')
            await page.screenshot(path=output/'before-routing.png')
            await page.locator('.intelCounts button').filter(has_text='CVEs in rule library').click()
            await expect(page.locator('#intelBody')).to_contain_text('No HTTPS route is running')
            await expect(page.locator('#referenceLibrary')).to_contain_text('eligible OWASP')
            await expect(page.locator('#referenceLibrary li')).to_have_count(
                len(app.ops.snapshot()['traffic_cves']['catalog']['codes']))
            await page.screenshot(path=output/'rule-library.png')
            await page.locator('nav [data-action="dashboard"]').click()
            await page.locator('[data-action="coverage:checks"]').click()
            await expect(page.locator('.coverageBody')).to_contain_text('No services configured')
            await page.keyboard.press('Escape')
            await page.locator('[data-action="coverage:cve"]').click()
            await expect(page.locator('#coverageRows article')).to_have_count(app.ops.coverage()[0]['linked'])
            await expect(page.locator('.coverageBody')).to_contain_text('Default workers only')
            await page.locator('.coverageDetail form button').click()
            await page.locator('nav [data-action="routing"]').click()
            await expect(page.locator('#routeCards')).to_contain_text('No services configured')
            await expect(page.locator('#routePreview .routeFlow li')).to_have_count(4)
            assert await page.evaluate('document.documentElement.scrollWidth<=innerWidth')
            if app.intelligence.sources:
                await page.locator('[data-action="dashboard"]').first.click()
                await expect(page.locator('.intelSummary')).to_contain_text(
                    format(app.intelligence.sources['cve']['count'],','))
                for w,h in ((1280,720),(1366,768),(1600,900),(1920,1080)):
                    await page.set_viewport_size(dict(width=w,height=h))
                    assert await page.evaluate('document.documentElement.scrollWidth<=innerWidth && document.documentElement.scrollHeight<=innerHeight')
                await page.locator('.intelSummary [data-action="intel:database"]').first.click()
                await expect(page.locator('#intelMessage')).to_contain_text('results')
                await page.fill('#ti-term','CVE-2024-23897')
                await page.check('#ti-kev')
                await page.locator('[data-action="ti:search"]').click()
                await page.locator('[data-intel-id="CVE-2024-23897"]').click()
                for name in ('kev','nvd','epss','cve'):
                    await expect(page.locator('dialog.opsDetail pre')).to_contain_text('"source": "'+name+'"')
                await page.locator('dialog.opsDetail button').click()
                await page.screenshot(path=output/'cve-search.png')
            assert not errors, errors
            await chromium.close()
            return
        if 'PR0TECT_CAPTURE_FEEDS' in os.environ:
            from pr0tect import intel_feeds as feeds
            path=Path(os.environ['PR0TECT_CAPTURE_FEEDS'])
            with patch.object(app.intelligence,'folder',path), patch.object(app.intelligence,'sources',feeds.inspect_db(path)), \
                 patch.object(app.intelligence,'recent',feeds.recent(path)), patch.object(app.intelligence,'kev_events',feeds.kev_window(path)):
                await page.reload()
                await expect(page.locator('.intelCounts button').first).to_contain_text(
                    format(app.intelligence.sources['cve']['count'],','))
                for width,height in ((1280,720),(1366,768),(1600,900),(1920,1080)):
                    await page.set_viewport_size(dict(width=width,height=height))
                    assert await page.evaluate('document.documentElement.scrollWidth<=innerWidth && document.documentElement.scrollHeight<=innerHeight')
                    await page.screenshot(path=output/f'gateway-{width}x{height}.png')
                await page.locator('[data-action="theme"]').click()
                await page.evaluate("Promise.all(document.getAnimations().filter(a=>a instanceof CSSTransition).map(a=>a.finished))")
                await page.screenshot(path=output/'gateway-light.png')
                await page.locator('.intelCounts [data-action="intel:kev"]').click()
                await expect(page.locator('#kevCatalog article')).to_have_count(25, timeout=30000)
                await expect(page.locator('#kevCatalog')).to_contain_text(
                    str(app.intelligence.sources['kev']['count'])+' results')
                await page.screenshot(path=output/'kev-catalog.png')
                await page.locator('[data-action="ti:kev-next"]').click()
                await expect(page.locator('#kevCatalog')).to_contain_text('26–50')
                await page.locator('[data-action="ti:kev-prev"]').click()
                await expect(page.locator('#kevCatalog')).to_contain_text('1–25')
                gap_data = await app.intelligence.kev_traffic(dict(group='gap'))
                await page.select_option('#ti-kev-group','gap')
                await page.locator('[data-action="ti:kev-filter"]').click()
                await expect(page.locator('#kevCatalog')).to_contain_text(str(gap_data['total'])+' results')
                await expect(page.locator('#kevCatalog article').first).to_contain_text('No explicit reference')
                await expect(page.locator('#kevCatalog')).not_to_contain_text('CVSS vector · local')
                check = page.locator('#kevCatalog article').first
                code = await check.locator('b').inner_text()
                await check.get_by_text('Review HTTP check').click()
                await expect(page.locator('#ti-cve')).to_have_value(code)
            await page.reload()
        for w,h in [(1920,1080),(1600,900),(1366,768),(1280,720),(390,740)]:
            await page.set_viewport_size(dict(width=w,height=h))
            await page.locator('.opsHead').wait_for()
            dims = await page.evaluate('[document.documentElement.scrollWidth,document.documentElement.scrollHeight]')
            print(w,h,dims,flush=True)
            if w>390:
                await expect(page.locator('.intelCounts')).to_be_in_viewport(ratio=1)
                await expect(page.locator('.intelCounts button')).to_have_count(6)
                assert await page.locator('nav button').count() <= 12
                assert await page.locator('#navigation').evaluate('n=>n.scrollHeight<=n.clientHeight')
                await expect(page.locator('#workspaceLinks')).to_be_hidden()
                await page.screenshot(path=output/f'dashboard-{w}x{h}.png')
                assert dims[1]<=h
            assert dims[0]<=w
        await page.locator('#toggle').click()
        await expect(page.locator('#toggle')).to_have_attribute('aria-expanded','true')
        await page.screenshot(path=output/'mobile-menu.png')
        await page.locator('nav [data-action="rules"]').click()
        await expect(page.locator('#toggle')).to_have_attribute('aria-expanded','false')
        await page.locator('#workspaceLinks [data-action="prefs:catalog"]').click()
        await expect(page.locator('#filterSignatures')).to_be_visible()
        assert await page.locator('#workspaceLinks').evaluate('n=>n.scrollWidth<=n.clientWidth')
        await page.locator('#toggle').click()
        await page.locator('nav [data-action="dashboard"]').click()
        await page.set_viewport_size(dict(width=1366,height=768))
        expected=app.ops.service_checks()['portal']['waf']['within']
        await expect(page.locator('.scanCount b')).to_have_text(str(expected))
        await expect(page.locator('.signatureSummary strong')).to_have_text([str(expected),str(expected),'0',str(expected),'0'])
        await page.locator('.signatureSummary').click()
        await expect(page.locator('#coverageTitle')).to_have_text(f'Total signatures · {expected}')
        await page.keyboard.press('Escape')
        await page.locator('.scanCount').click()
        await expect(page.locator('.scanBreakdown b')).to_have_text([str(expected),str(expected),'0','0'])
        await expect(page.locator('.opsService')).to_contain_text(f'{expected} HTTP checks')
        events = app.ops.snapshot()['events']
        matched = [e for e in events if e['findings']]
        ids = {f['id'] for e in matched for f in e['findings']}
        assert ids
        evaluations = {i for i in ids if '-BLOCKING-EVALUATION.' in app.settings.signatures[i]['source']}
        detections = ids - evaluations
        count = sum(len(detections.intersection(e.get('ids', []))) for e in events)
        await expect(page.locator('.opsCard[aria-label="Matches"] b')).to_have_text(str(count))
        print('Detection matches', count, 'evaluation IDs', sorted(evaluations), flush=True)
        evidence = page.locator('.coverageBody article details')
        await expect(evidence).to_contain_text(
            f'{len(ids)} distinct OWASP IDs matched across {len(matched)} of {len(events)} retained requests')
        await evidence.locator('summary').click()
        await expect(evidence).to_contain_text(f'{len(detections)} detection IDs · {len(evaluations)} blocking evaluation ID')
        await expect(evidence.locator('[data-observed]')).to_have_count(len(ids))
        for code in ids:
            if '-BLOCKING-EVALUATION.' in app.settings.signatures[code]['source']:
                await expect(evidence).to_contain_text(code+' · Blocking evaluation')
        await page.screenshot(path=output/'scan-evidence.png')
        rule = sorted(ids)[0]
        receipts = [e for e in matched if any(f['id']==rule for f in e['findings'])]
        await evidence.locator('[data-observed]').filter(has_text=f'{rule} ·').first.click()
        modal = page.locator('dialog.opsDetail:not(.coverageDetail)')
        await expect(modal.locator('article')).to_have_count(len(receipts))
        for row in await modal.locator('article').all():
            await expect(row).to_contain_text(f'{rule} ·')
        print('Scan evidence',expected,len(ids),len(matched),len(events),rule,len(receipts),flush=True)
        await page.keyboard.press('Escape')
        await page.keyboard.press('Escape')
        await page.locator('[data-action="coverage:policy"]').click()
        await expect(page.locator('.coverageBody')).to_contain_text('in at least one blocking policy')
        await page.keyboard.press('Escape')
        await expect(page.locator('.opsCards b').first).to_have_text(str(len(app.listeners.activity.events)))
        await expect(page.locator('.opsService')).to_contain_text('Blocking')
        await page.locator('[data-action="coverage:checks"]').click()
        check=app.ops.service_checks()['portal']
        await expect(page.locator('.coverageBody')).to_contain_text(str(check['waf']['within'])+' unique attack rules')
        await expect(page.locator('.coverageBody')).to_contain_text(str(check['waf']['tagged'])+' carry attack tags')
        await expect(page.locator('.coverageBody')).to_contain_text('Upload scanning · off')
        await expect(page.locator('.coverageBody')).to_contain_text('distinct OWASP IDs matched')
        await page.screenshot(path=output/'service-checks.png')
        await page.locator('[data-policy-rules="portal"]').click()
        await expect(page.locator('#coverageService')).to_have_value('portal')
        w=check['waf']
        unknown=sum(count for level,count in w['levels'].items() if level not in ('1','2','3','4'))
        counts=dict(all=w['tagged'],within=w['within'],removed=w['removed'],unknown=unknown,
                    above=w['tagged']-w['within']-w['removed']-unknown)
        for group,count in counts.items():
            control=page.locator(f'#policySummary [data-scope="{group}"]')
            await expect(control).to_contain_text('· '+str(count))
            await control.click()
            await expect(page.locator('#coverageRows article')).to_have_count(count)
            if group=='within':
                await page.screenshot(path=output/'service-policy.png')
        print('Policy groups',counts,flush=True)
        await page.select_option('#coverageService','')
        await expect(page.locator('#coverageRows article')).to_have_count(w['tagged'])
        await expect(page.locator('#policySummary')).to_contain_text('Select an HTTPS service')
        await page.keyboard.press('Escape')
        await page.locator('.opsCard[aria-label="Matches"]').click()
        await expect(page.locator('dialog')).to_contain_text('Each OWASP detection ID counts once')
        await page.keyboard.press('Escape')
        for label, expected_ids in [('Signature', detections), ('Blocking evaluation', evaluations),
                                    ('All rule IDs', {i for e in events for i in e.get('ids', [])})]:
            await page.select_option('#opsGroup', label=label)
            await expect(page.locator('.opsRank span')).to_have_count(len(expected_ids))
            assert set(await page.locator('.opsRank span').all_text_contents()) == expected_ids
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
        await expect(page.locator('.coverageBar [data-action="intel:managed"] b')).to_have_text(str(len(app.intelligence.pack['rules'])))
        await page.locator('nav [data-action="software"]').click()
        await expect(page.locator('#gatewayView')).not_to_contain_text('Installation history')
        await expect(page.locator('[data-action="crs:start"]')).to_be_visible()
        await page.locator('nav [data-action="dashboard"]').click()
        await page.locator('.opsHead').wait_for()
        if os.getenv('PR0TECT_TEST_SIGNED_CRS')=='1':
            before=app.firewall.manifest['package']
            await page.locator('.opsStrip [data-action="crs:start"]').click()
            await page.locator('#applySignatures').wait_for(timeout=120000)
            assert app.firewall.manifest['package']==before
            impact=page.locator('#signatureProgress .serviceImpact strong')
            old_count=app.ops.service_checks()['portal']['waf']['within']
            await expect(impact).to_contain_text(f'portal · {old_count} → ')
            proposed_count=int((await impact.inner_text()).split('→ ')[1])
            await page.locator('#signatureProgress .serviceImpact summary').click()
            await page.screenshot(path=output/'signature-impact.png')
            await page.locator('#applySignatures').click()
            await expect(page.locator('#signatureProgress')).to_contain_text('Verified CRS',timeout=90000)
            assert app.firewall.manifest['package']!=before
            upgraded=app.ops.service_checks()['portal']['waf']
            assert upgraded['within']==proposed_count
            print('Signed service policy',upgraded,flush=True)
            assert upgraded['package']==app.firewall.manifest['package']
            assert upgraded['tagged']==sum(upgraded['levels'].values())+upgraded['removed']
            for template in app.intelligence.pack['rules']:
                if 'additional' in template or template['name'] in ('tinyice-ingest','iris-graphql'):
                    tested=await app.intelligence.validate_rule(template,'portal')
                    assert tested['native']['version']==app.firewall.manifest['package']
                    print('Signed group',template['name'],tested['native']['version'],tested['controls'],flush=True)
            await page.keyboard.press('Escape')
            active=app.ops.coverage()[0]['tagged']
            await expect(page.locator('[data-action="coverage:tagged"] b')).to_have_text(str(active))
            await page.locator('[data-action="coverage:tagged"]').click()
            await page.select_option('#coverageService','portal')
            await page.locator('#policySummary [data-scope="within"]').click()
            await expect(page.locator('#coverageRows article')).to_have_count(upgraded['within'])
            await page.screenshot(path=output/'signed-policy.png')
            await page.locator('.coverageDetail [data-action="crs:start"]').click()
            await expect(page.locator('#signatureProgress')).to_contain_text('already installed',timeout=45000)
            await page.keyboard.press('Escape')
            await page.locator('.opsStrip [data-action="prefs:rulesets"]').first.click()
            await page.locator('[data-action="crs:rollback"]').click()
            page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept()))
            await page.locator('[data-action="crs:approve"]').click(timeout=30000)
            await expect(page.locator('#toast')).to_contain_text('applied',timeout=30000)
            assert app.firewall.manifest['package']==before
            print('Verified dashboard upgrade',active,'and rollback',before,flush=True)
            await page.locator('nav [data-action="dashboard"]').click()
            await expect(page.locator('[data-action="coverage:tagged"] b')).to_have_text(str(app.ops.coverage()[0]['tagged']))
        rows = [r for r in app.firewall.manifest['rows'] if r['loaded']]
        await expect(page.locator('[data-action="coverage:tagged"]')).to_contain_text(
            'of '+str(sum(r['directive']=='SecRule' for r in rows))+' OWASP')
        linked = [r for r in rows if r['cves'] and r['directive']=='SecRule']
        named = sorted({v for r in linked for v in r['cves']})
        for key,expected in [('loaded',len(rows)),('tagged',sum(bool(r['tags']) for r in rows if r['directive']=='SecRule')),
                             ('linked',len(linked)),('cve',len(named))]:
            control = page.locator(f'[data-action="coverage:{key}"]')
            await expect(control.locator('b')).to_have_text(str(expected))
            await control.click()
            await expect(page.locator('#coverageRows article')).to_have_count(len(linked) if key=='cve' else expected)
            await page.keyboard.press('Escape')
        for cve in named[:4]:
            await page.locator(f'[data-action="coverage:{cve}"]').click()
            await expect(page.locator('#coverageQuery')).to_have_value(cve)
            await page.select_option('#coverageService','portal')
            await expect(page.locator('#coverageRows article')).to_have_count(sum(cve in r['cves'] for r in linked))
            await page.fill('#coverageQuery','')
            await expect(page.locator('#coverageRefs [data-ref]')).to_have_count(len(named))
            await expect(page.locator('#coverageRows')).to_contain_text('Above policy level')
            await page.locator('#coverageRefs [data-ref]').first.click()
            await expect(page.locator('#coverageQuery')).to_have_value(named[0])
            await page.locator('.coverageDetail form button').click()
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
        if os.getenv('PR0TECT_TEST_SIGNED_CRS')=='1':
            await page.locator('[data-action="crs:guided"]').click()
            await expect(page.locator('#reviewResult')).to_contain_text('Loaded attack signatures',timeout=120000)
            assert app.firewall.pending['operation']=='stage'
            assert app.firewall.manifest['package']==before
            await page.screenshot(path=output/'signature-preview.png')
        await page.select_option('#policyMode','monitor')
        await page.fill('#policyOutbound','4')
        await page.locator('[data-action="crs:policy"]').click()
        await page.locator('[data-action="crs:approve"]').wait_for(timeout=25000)
        await expect(page.locator('#reviewResult .serviceImpact')).to_contain_text('portal')
        await expect(page.locator('#reviewResult .serviceImpact')).to_contain_text('Monitor')
        page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept()))
        async with page.expect_response(lambda r:r.url.endswith('/api/settings/crs-approve'),timeout=30000) as approval:
            await page.locator('[data-action="crs:approve"]').click()
        approved=await (await approval.value).json()
        assert approved.get('policies',{}).get('portal',{}).get('mode')=='monitor',approved.get('error')
        await expect(page.locator('#toast')).to_contain_text('applied',timeout=25000)
        await page.locator('[data-action="dashboard"]').first.click()
        await expect(page.locator('.opsService')).to_contain_text('Monitoring only')
        assert app.firewall.pools['portal'].manifest['settings']['outbound']==4
        await expect(page.locator('[data-action="coverage:loaded"] b')).to_have_text(
            str(len(app.firewall.pools['portal'].manifest['accepted_ids'])))
        await page.locator('[data-action="coverage:checks"]').click()
        await expect(page.locator('.coverageBody')).to_contain_text('Monitoring')
        await expect(page.locator('.coverageBody')).to_contain_text('Requests and responses')
        await page.keyboard.press('Escape')
        await page.locator('.opsGrid [data-action="routing"]').click()
        service = app.listeners.snapshot()['services'][0]
        flow = page.locator('#routeCards .routeFlow')
        await expect(flow).to_contain_text(service['host'])
        await expect(flow).to_contain_text(service['address']+':'+str(service['upstream']))
        await expect(flow).to_contain_text('Monitoring')
        await page.select_option('[data-filter=tenant]',service['tenant'])
        await page.select_option('[data-filter=kind]','https')
        await page.locator('[data-action="recipe:larger"]').click()
        assert await page.locator('#routeCards').evaluate('el=>+el.style.zoom')>1
        await page.locator('[data-action="recipe:fit"]').click()
        await page.get_by_text('Planned firewall worksheet').first.click()
        await page.select_option('[data-sheet]','OPNsense')
        assert 'OPNsense' in await page.locator('[id^="sheet-"]').first.input_value()
        await page.select_option('[data-filter=kind]','')
        await page.select_option('[data-filter=tenant]','')
        await page.fill('#routeSearch','absent.example')
        await expect(page.locator('#routeCards')).to_contain_text('No matching routes')
        await page.fill('#routeSearch',service['host'])
        await expect(flow).to_be_visible()
        await page.locator('#toast').wait_for(state='hidden',timeout=8500)
        await page.screenshot(path=output/'routing.png',full_page=True)
        await page.locator('details.routeCard summary').click()
        for key,value in [('host','site.example'),('port',str(service['port'])),('address','10.1.2.3'),('upstream','9443')]:
            await page.fill(f'[data-draft="{key}"]',value)
        await expect(page.locator('#routePreview')).to_contain_text('Port assigned')
        await page.set_viewport_size(dict(width=390,height=740))
        assert await page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        await page.locator('[data-action="useDraft"]').click()
        await expect(page.locator('#lr-host')).to_have_value('site.example')
        await expect(page.locator('#lr-upstream')).to_have_value('9443')
        await page.select_option('#lr-preset','wp')
        await expect(page.locator('#lr-kind')).to_have_value('https')
        await page.locator('[data-action="recipe:port"]').click()
        assert int(await page.locator('#lr-port').input_value())!=service['port']
        page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept('testdraft')))
        await page.locator('[data-action="recipe:draft"]').click()
        await expect(page.locator('#toast')).to_contain_text('Private draft saved')
        await page.fill('#lr-host','other.example')
        page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept('testdraft')))
        await page.locator('[data-action="recipe:load"]').click()
        await expect(page.locator('#lr-host')).to_have_value('site.example')
        assert len(app.listeners.items)==1
        await page.set_viewport_size(dict(width=1366,height=768))
        await page.locator('nav [data-action="service"]').click()
        await page.keyboard.press('Control+k')
        await page.fill('#query','OpenAI')
        await expect(page.locator('#results [data-action="intel:ai"]')).to_be_visible()
        await page.fill('#query','ruleset')
        await expect(page.locator('#results [data-action="prefs:rulesets"]')).to_be_visible()
        async def guide(key):
            await page.locator('[data-action="guide:'+key+'"]').click()
        await page.locator('nav [data-action="service"]').click()
        await page.locator('#workspaceLinks [data-action="protect:new"]').click()
        await guide('next')
        await expect(page.locator('#lr-result')).to_contain_text('Complete')
        await page.fill('#lr-name','guided')
        await guide('next')
        await page.fill('#lr-host','guided.example.test')
        await guide('next')
        await page.fill('#lr-address',origin['address'])
        await page.fill('#lr-upstream',str(origin['upstream']))
        await page.fill('#lr-identity',origin['identity'])
        await guide('next')
        await page.fill('#lr-allow',origin['allow'])
        await page.set_input_files('#lr-ca',dict(name='test.pem',mimeType='text/plain',buffer=origin['ca'].encode()))
        await guide('next')
        await expect(page.locator('#guideDiagram')).to_contain_text('guided.example.test')
        await page.locator('#toast').wait_for(state='hidden',timeout=8500)
        await page.screenshot(path=output/'service-guide.png',full_page=True)
        await page.locator('[data-action="protect:test"]').click()
        await page.locator('[data-action="guide:edit"]').wait_for(timeout=12000)
        assert 'guided' not in app.listeners.items
        await guide('edit')
        await guide('prev')
        await expect(page.locator('#lr-allow')).to_have_value(origin['allow'])
        assert await page.locator('#lr-ca').evaluate('el=>el.files.length')==1
        await guide('all')
        await page.select_option('#lr-kind','tcp')
        await expect(page.locator('#lr-dispatch')).to_be_visible()
        await expect(page.locator('#guideTls')).to_be_hidden()
        await guide('rd')
        await expect(page.locator('#net-rd')).to_be_visible()
        await page.locator('nav [data-action="routing"]').click()
        await page.locator('details:has([data-action="net:list"]) > summary').first.click()
        await page.locator('[data-action="net:list"]').click()
        await page.locator('#net-local option').first.wait_for(state='attached')
        await expect(page.locator('#net-local')).to_contain_text('lo')
        async def section(key):
            parent=('rules' if key in ('uploads','network','managed') else
                    'intel:ai' if key in ('ai','lab','builder','queue') else
                    'intel:inspection' if key in ('categories','kev','inspection') else 'intel:overview')
            await page.locator(f'nav [data-action="{parent}"]').click()
            if parent!='intel:'+key:
                await page.locator(f'#workspaceLinks [data-action="intel:{key}"]').click()
            await expect(page.locator('nav .active')).to_have_attribute('data-action',parent)
            await page.locator('.intelPanel').first.wait_for()
        async def ti(key):
            await page.locator('[data-action="ti:'+key+'"]').click()
        av_db = os.getenv('PR0TECT_AV_DB')
        if av_db and os.getenv('PR0TECT_CHECK_UPLOADS')=='1':
            app.intelligence.uploads.folder=Path(av_db)
            app.intelligence.uploads.certs=Path(os.environ['PR0TECT_AV_CERTS'])
        await section('uploads')
        await expect(page.locator('#avStatus')).to_contain_text('Scanner off')
        await expect(page.locator('[data-action="ti:uploads:block"]')).to_be_disabled()
        if os.environ.get('PR0TECT_CHECK_UPLOADS')=='1':
            scanner=app.intelligence.uploads
            task=asyncio.create_task(scanner.loop())
            try:
                async def change(key):
                    page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept()))
                    await ti('uploads:'+key)
                if av_db:
                    await ti('uploads:load')
                else:
                    await change('setup')
                await expect(page.locator('#avStatus')).to_contain_text('malware signatures',timeout=360000)
                assert scanner.ready,scanner.error
                print('Private database',scanner.manifest['signatures'],flush=True)
                await change('monitor')
                await expect(page.locator('#avAssignments')).to_contain_text('Monitor only')
                await change('block')
                await expect(page.locator('#avAssignments')).to_contain_text('Blocking')
                await expect(page.locator('[data-action="ti:uploads:stop"]')).to_be_disabled()
                await page.locator('#avStatus summary').click()
                await page.screenshot(path=output/'upload-protection.png',full_page=True)
                await page.locator('nav [data-action="dashboard"]').click()
                await expect(page.locator('.coverageBar [data-action="intel:uploads"]')).to_contain_text(format(scanner.manifest['signatures'],','))
                assert await page.evaluate('document.documentElement.scrollHeight<=innerHeight')
                sig=app.ops.snapshot()['signatures']
                assert sig['total']==sig['http']+scanner.manifest['signatures']
                await expect(page.locator('.signatureSummary strong').first).to_have_text(format(sig['total'],','))
                print('Signature totals',sig,flush=True)
                await page.screenshot(path=output/'signatures-with-uploads.png')
                await page.locator('.coverageBar [data-action="intel:uploads"]').click()
                await change('remove-portal')
                await expect(page.locator('#avAssignments')).to_contain_text('No HTTPS services assigned')
                await change('stop')
                await expect(page.locator('#avStatus')).to_contain_text('Scanner off',timeout=20000)
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
        await section('overview')
        await expect(page.locator('.intelPanel')).to_contain_text('KEV')
        await section('setup')
        await ti('confirm')
        await ti('back')
        await page.select_option('#ti-period','21600')
        await ti('confirm')
        await ti('setup')
        await expect(page.locator('#ti-interval-kev')).to_have_value('360')
        await section('review')
        await ti('list:kev')
        await expect(page.locator('#intelMessage')).to_have_text('Waiting for the first successful sync with publication dates.' if 'kev' not in app.intelligence.recent else 'KEV · '+str(app.intelligence.summary()['review']['kev'])+' without a mapped signature')
        await section('database')
        await page.fill('#ti-term','CVE-2024-23897')
        await ti('search')
        await expect(page.locator('#intelMessage')).to_contain_text('results')
        await ti('next')
        await ti('prev')
        await section('library')
        await expect(page.locator('#ti-source')).to_have_value('kev')
        await section('jobs')
        await page.fill('#ti-interval-kev','95')
        ready=asyncio.Event()
        done=asyncio.Event()
        async def work(name):
            app.intelligence.progress[name]='Validating records'
            ready.set()
            await done.wait()
        with patch.object(app.intelligence,'job',side_effect=work):
            task=asyncio.create_task(app.intelligence.run('kev'))
            await ready.wait()
            try:
                await expect(page.locator('#ti-live')).to_contain_text('Validating records')
                await expect(page.locator('[data-action="ti:run:kev"]')).to_be_disabled()
                await expect(page.locator('#ti-interval-kev')).to_have_value('95')
            finally:
                done.set()
                await task
            await expect(page.locator('#ti-state-kev')).to_contain_text('Scheduled')
            await expect(page.locator('#ti-interval-kev')).to_have_value('95')
        await ti('pause:kev')
        await page.locator('[data-action="ti:resume:kev"]').wait_for()
        await ti('resume:kev')
        await page.locator('[data-action="ti:pause:kev"]').wait_for()
        await page.fill('#ti-interval-kev','75')
        await ti('save:kev')
        await expect(page.locator('#intelMessage')).to_contain_text('Saved')
        assert app.intelligence.state['jobs']['kev']['interval']==4500
        from pr0tect import intel_feeds as feeds
        data=dict(status='PUBLISHED',affected=[dict(product='Jenkins',vendor='Jenkins Project',
                          versions=[dict(version='2.441',status='affected')])])
        feeds.store(app.intelligence.folder,'kev',[('CVE-2024-23897','Test KEV','2026-01-01',None,
                    dict(published='2026-01-01'))],'test-kev')
        feeds.store(app.intelligence.folder,'cve',[('CVE-2024-23897','Test advisory','2026-01-01',9.1,data)],'test')
        app.intelligence.sources=feeds.inspect_db(app.intelligence.folder)
        await section('inspection')
        await expect(page.locator('#intelBody')).to_contain_text('HTTP checks')
        await expect(page.locator('#gatewayView')).not_to_contain_text('Service inventory')
        await page.screenshot(path=output/'traffic-coverage.png')
        # Verify migrations can still reach an explicitly saved legacy comparison.
        await app.intelligence.request('inventory',dict(service='portal',application='App',
            product='Jenkins',vendor='Jenkins Project',version='2.441',os='',build='',sbom={}), 'tester')
        async def legacy(action):
            await section('overview')
            await page.locator('#savedComparisons summary').click()
            await page.locator(f'#savedComparisons [data-action="intel:{action}"]').click()
        await legacy('gaps')
        await page.fill('#ti-product','jenk')
        await ti('products')
        await ti('pick-product:0')
        await expect(page.locator('#ti-vendor')).to_have_value('jenkins project')
        await page.fill('#ti-product','Jenkins')
        await page.fill('#ti-vendor','Jenkins Project')
        await page.fill('#ti-version','2.441')
        await ti('inventory')
        await expect(page.locator('#intelMessage')).to_contain_text('Saved')
        await page.locator('nav [data-action="dashboard"]').click()
        await expect(page.locator('.opsHead')).to_be_visible()
        await expect(page.locator('#gatewayView')).not_to_contain_text('inventory')
        await expect(page.locator('.intelLinks')).to_contain_text('Patch matches')
        await legacy('priorities:kev_gap')
        await expect(page.locator('#ti-group')).to_have_value('kev_gap')
        await expect(page.locator('#ti-findings')).to_contain_text('CVE-2024-23897')
        await page.locator('nav [data-action="dashboard"]').click()
        await legacy('priorities:uncovered')
        await expect(page.locator('#intelMessage')).to_contain_text('1 distinct CVE')
        await expect(page.locator('#ti-group')).to_have_value('uncovered')
        await page.screenshot(path=output/'gap-actions.png')
        for group in ('review_pending','inactive_check','unmapped','test_template'):
            await ti('group:'+group)
            await expect(page.locator('#ti-group')).to_have_value(group)
            await expect(page.locator('#ti-findings article')).to_have_count(int(group=='test_template'))
        await expect(page.locator('#ti-findings')).to_contain_text('CVE-2024-23897')
        await section('categories')
        await page.fill('#ti-category','SQL injection')
        await ti('categories')
        await expect(page.locator('#categoryRows article')).to_have_count(1)
        await expect(page.locator('#categoryRows')).to_contain_text('Rule IDs')
        await section('network')
        await expect(page.locator('#intelBody')).to_contain_text('No checks available')
        await section('lab')
        await page.select_option('#ti-target','pack:jenkins-cli')
        await ti('lab')
        await expect(page.locator('#intelBody article').first).to_contain_text('Passed',timeout=25000)
        await page.locator('#intelBody article details summary').first.click()
        await expect(page.locator('#intelBody')).to_contain_text('matched and denied')
        await page.screenshot(path=output/'rule-lab.png')
        await section('kev')
        await expect(page.locator('#kevChanges')).to_contain_text('No recorded changes')
        await expect(page.locator('#kevCatalog')).to_contain_text('Template jenkins-cli')
        await page.fill('#ti-kev-term','absent')
        await ti('kev-filter')
        await expect(page.locator('#kevCatalog')).to_contain_text('0 results')
        await page.fill('#ti-kev-term','CVE-2024-23897')
        await page.select_option('#ti-kev-group','library')
        await ti('kev-filter')
        await expect(page.locator('#kevCatalog article')).to_have_count(1)
        await page.locator('#kevCatalog [data-intel-id]').first.click()
        await expect(page.locator('dialog pre')).to_contain_text('Test KEV')
        await page.keyboard.press('Escape')
        await legacy('priorities')
        await page.fill('#ti-filter','unrelated')
        await ti('group')
        await expect(page.locator('#intelMessage')).to_contain_text('0 recorded')
        await page.fill('#ti-filter','jenkins')
        await ti('group:uncovered')
        await expect(page.locator('#ti-findings')).to_contain_text('Uncovered')
        await page.screenshot(path=output/'coverage.png')
        await expect(page.locator('#ti-findings')).to_contain_text('CVE-2024-23897')
        await expect(page.locator('#ti-findings')).to_contain_text('Isolated controls passed')
        await page.set_viewport_size(dict(width=1280,height=720))
        assert await page.locator('[data-action^="ti:group:"]').evaluate_all(
            'buttons=>buttons.length>0 && buttons.every(b=>b.scrollHeight<=b.clientHeight+1 && b.scrollWidth<=b.clientWidth+1)')
        await page.select_option('#ti-group','available')
        await expect(page.locator('#intelMessage')).to_contain_text('Managed mitigation available')
        await ti('group:unknown')
        await expect(page.locator('#intelMessage')).to_contain_text('0 recorded')
        await ti('group:critical')
        await expect(page.locator('#ti-findings')).to_contain_text('CVE-2024-23897')
        await ti('analyze')
        await expect(page.locator('#intelMessage')).to_contain_text('1 recorded')
        await ti('prepare:0')
        await expect(page.locator('#intelBody')).to_contain_text('jenkins-cli')
        await section('managed')
        await page.fill('#ti-find-rule','CVE-2026-44342')
        await expect(page.locator('.managedTemplate:visible')).to_have_count(1)
        await expect(page.locator('.managedTemplate:visible')).to_contain_text('GET only')
        await page.screenshot(path=output/'advisory-pack.png')
        await page.fill('#ti-find-rule','CVE-2026-45281')
        await expect(page.locator('.managedTemplate:visible')).to_have_count(1)
        await expect(page.locator('.managedTemplate:visible li')).to_have_count(2)
        await page.fill('#ti-find-rule','calendar-proxy-write')
        await expect(page.locator('.managedTemplate:visible')).to_contain_text('Nextcloud')
        await page.fill('#ti-find-rule','')
        await page.screenshot(path=output/'managed-templates.png')
        await ti('propose:dotenv')
        await expect(page.locator('#intelMessage')).to_contain_text('Saved')
        await section('queue')
        await ti('policy')
        await expect(page.locator('#intelMessage')).to_contain_text('Saved')
        page.once('dialog',lambda dialog:asyncio.create_task(dialog.accept()))
        rule_id=next(k for k,r in app.intelligence.state['rules'].items() if r['rule']['name']=='jenkins-cli')
        await ti('monitor:'+rule_id)
        await page.locator('[data-action="ti:block:'+rule_id+'"]').wait_for()
        app.listeners.items['portal'].clients.clear()
        before=len(client.received)
        await client.send(b'GET /cli?ignored=synthetic-private HTTP/1.1\r\nHost: app.example\r\n\r\n')
        assert len(client.received)==before+1
        await page.locator('nav [data-action="dashboard"]').click()
        hits=page.locator('.intelLinks [aria-label="Patch matches"]')
        await expect(hits.locator('b')).to_have_text('1',timeout=16000)
        await expect(page.locator('.intelLinks [aria-label="Patch blocks"] b')).to_have_text('0')
        await hits.click()
        await expect(page.locator('dialog article')).to_contain_text('CVE-2024-23897 · Monitor only')
        await expect(page.locator('dialog article')).not_to_contain_text('synthetic-private')
        await page.screenshot(path=output/'patch-event.png')
        await page.keyboard.press('Escape')
        await expect(page.locator('.intelCounts button').nth(3)).to_contain_text('1 of 1')
        await expect(page.locator('.intelCounts button').nth(4)).to_contain_text('0 · 1 monitor only')
        for option, label in [('CVE', 'CVE-2024-23897'), ('Inspection matches', 'Virtual patch · monitor')]:
            await page.select_option('#opsGroup', label=option)
            group = page.locator('.opsRank').filter(has_text=label)
            await expect(group.locator('b')).to_have_text('1')
            await group.click()
            await expect(page.locator('dialog article')).to_contain_text('CVE-2024-23897')
            await page.keyboard.press('Escape')
        await section('inspection')
        await expect(page.locator('#intelBody')).to_contain_text('CVE-2024-23897')
        await expect(page.locator('#intelBody')).to_contain_text('1 of 1 CVE records')
        await page.fill('#routeQuery','unlisted')
        await expect(page.locator('#trafficRoutes article:visible')).to_have_count(0)
        for key in ('cve-2024-23897', rule_id, 'portal'):
            await page.fill('#routeQuery',key)
            await expect(page.locator('#trafficRoutes article:visible')).to_have_count(1)
        await section('ai')
        await page.screenshot(path=output/'ai-setup.png')
        await ti('connect')
        await expect(page.locator('#intelMessage')).to_contain_text('Enter your OpenAI')
        await page.fill('#ti-quickkey','isolated-test-key')
        with patch.object(app.intelligence,'provider',return_value=dict(ok=True)) as provider:
            await ti('connect')
            await expect(page.locator('#intelBody')).to_contain_text('Both models passed')
            assert [call.args[0] for call in provider.call_args_list]==['gpt-5.4-mini','gpt-5.4']
        await expect(page.locator('#intelBody')).not_to_contain_text('isolated-test-key')
        await page.locator('#aiOptions summary').click()
        await page.select_option('#ti-provider','local')
        await page.fill('#ti-model','generator')
        await page.fill('#ti-reviewer','reviewer')
        await page.check('#ti-enabled')
        await page.check('#ti-auto')
        await ti('provider')
        await expect(page.locator('#intelBody')).to_contain_text('Scheduled suggestions on')
        with patch.object(app.intelligence,'provider',return_value=dict(ok=True)):
            await ti('test-provider')
            await expect(page.locator('#intelBody')).to_contain_text('Both models passed')
        await page.locator('#aiOptions summary').click()
        await page.uncheck('#ti-auto')
        await ti('provider')
        await expect(page.locator('#intelBody')).to_contain_text('Scheduled suggestions off')
        await page.locator('#priorFindings summary').click()
        await page.fill('#ti-question','Research Jenkins vulnerabilities')
        await ti('research')
        await expect(page.locator('#researchRows')).to_contain_text('CVE-2024-23897')
        await page.screenshot(path=output/'research.png')
        await page.select_option('#ti-template','git-config')
        with patch.object(app.intelligence,'provider',side_effect=[dict(template='git-config',method='GET'),dict(approve=True)]):
            await ti('generate')
            await expect(page.locator('#intelMessage')).to_contain_text('Suggestion ready')
        await page.select_option('#ti-template','confluence-setup')
        await ti('manual')
        await expect(page.locator('#intelMessage')).to_contain_text('Saved')
        from pr0tect import intel_feeds as feeds
        feeds.store(app.intelligence.folder,'cve',[('CVE-2026-12345','Fixture','2026-01-01',None,dict(status='PUBLISHED'))],'test')
        await section('database')
        await page.locator('[data-action="intel:builder:CVE-2026-12345"]').click()
        await expect(page.locator('#ti-advisory')).to_contain_text('Fixture')
        await page.fill('#ti-cve','CVE-2021-39226')
        await ti('lookup')
        await expect(page.locator('#ti-advisory')).to_contain_text('Signed mitigation available')
        await ti('propose:grafana-snapshot')
        await expect(page.locator('#intelBody')).to_contain_text('/dashboard/snapshot/:key',timeout=15000)
        await section('database')
        await page.locator('[data-action="intel:builder:CVE-2026-12345"]').click()
        await expect(page.locator('#ti-advisory')).to_contain_text('Fixture')
        await page.fill('#ti-path','/candidate/export\n/public/status')
        await page.fill('#ti-reason','Documented operator restriction')
        await ti('label-paths')
        await page.select_option('#ti-purpose-0','export')
        await page.select_option('#ti-usage-0','restricted')
        await page.screenshot(path=output/'draft.png')
        vote=dict(include=[1],risk='medium',control='account')
        with patch.object(app.intelligence,'provider',side_effect=[vote,vote]):
            page.once('dialog',lambda d:asyncio.create_task(d.accept()))
            await ti('draft-check')
            await expect(page.locator('#intelBody')).to_contain_text('AI draft',timeout=20000)
        await expect(page.locator('#intelBody')).not_to_contain_text('/public/status')
        await section('builder')
        await page.fill('#ti-cve','CVE-2026-12345')
        await page.fill('#ti-path','/')
        await page.fill('#ti-reason','Test documented mitigation')
        await ti('build-check')
        await expect(page.locator('#intelMessage')).to_contain_text('literal')
        await expect(page.locator('#ti-reason')).to_have_value('Test documented mitigation')
        await page.fill('#ti-path','/restricted/export\n/restricted/report')
        await ti('build-check')
        await expect(page.locator('#intelBody')).to_contain_text('custom-cve',timeout=15000)
        await expect(page.locator('#intelBody')).to_contain_text('Manual review required')
        await expect(page.locator('#intelBody')).to_contain_text('/restricted/report')
        await section('history')
        await expect(page.locator('#intelBody')).to_contain_text('monitor')
        await ti('suspend')
        await expect(page.locator('#intelSuspend')).to_have_text('Resume monitoring')
        await page.locator('nav [data-action="routing"]').click()
        await page.locator('details:has([data-action="net:list"]) > summary').first.click()
        async def network(action):
            await page.locator('[data-action="net:'+action+'"]').click()
        await network('list')
        await page.locator('#net-local option').first.wait_for(state='attached')
        await page.select_option('#net-local',value=await page.locator('#net-local option').filter(has_text='127.0.0.1').first.get_attribute('value'))
        for key,value in dict(name='west',tenant='example',network='127.0.0.0/8').items():
            await page.fill('#net-'+key,value)
        await network('add')
        await page.locator('[data-action="net:remove:west"]').wait_for(state='attached')
        await page.locator('details:has([data-action="net:test"]) > summary').first.click()
        await page.select_option('#net-rd','west')
        port=str(free_port())
        for key,value in dict(rdname='desktop',address='127.0.0.3',allow='127.0.0.0/8',
                              host='desktop.example',tcp=port,udp=port).items():
            await page.fill('#net-'+key,value)
        backend=await asyncio.start_server(lambda r,w:w.close(),'127.0.0.3',0)
        original=asyncio.open_connection
        async def remap(host,port,**opts):
            if (host,port)==('127.0.0.3',443):
                port=backend.sockets[0].getsockname()[1]
            return await original(host,port,**opts)
        async with backend:
            with patch.object(asyncio,'open_connection',remap):
                await network('test')
                await expect(page.locator('#rdReview')).to_contain_text('TCP reachable')
                await network('enable')
                await page.fill('#routeSearch','desktop')
                await expect(page.locator('#routeCards')).to_contain_text('desktop-udp')
                assert app.listeners.items['desktop-udp'].parent_for() is app.listeners.items['desktop']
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
        self.routes.customers = app.customers
        app.url = 'https://gateway.example'
        self.routes.settings = app.settings
        self.routes.firewall = app.firewall
        self.addAsyncCleanup(app.firewall.close)
        await app.firewall.start()
        app.settings.load_catalog(manifest=app.firewall.manifest)
        default = app.ops.coverage()[0]
        self.assertEqual(default['services'], [])
        self.assertEqual(default['ids'],len(app.firewall.manifest['accepted_ids']))
        if os.getenv('PR0TECT_CHECK_LIVE_KEV')=='1':
            # Use only this disposable gateway's database, never a supplied feed directory.
            await browser(app,output,self.cfg,self)
            return
        if 'PR0TECT_TEST_FEEDS' in os.environ:
            from pr0tect.intel_feeds import inspect_db
            path=Path(os.environ['PR0TECT_TEST_FEEDS'])
            with patch.object(app.intelligence,'folder',path), patch.object(app.intelligence,'sources',inspect_db(path)):
                await browser(app,output,self.cfg,self)
        else:
            await browser(app,output,self.cfg,self)
        self.http_only = True
        self.cfg['methods'] = 'GET HEAD POST'
        await self.enable()
        await observe(self,output)
        report = json.dumps(app.state())
        self.assertNotIn('synthetic-private',report)
        self.assertNotIn('preference=dark',report)
        self.assertNotIn('/search?',report)
        self.assertEqual(app.listeners.activity.events[0]['reason'],'Rate limit')
        await browser(app,output,self.cfg,self)
        self.assertTrue(all(r['verdict'] in ('pass','unscored') for r in
                            json.loads((output/'validation.json').read_text())))


if __name__=='__main__':
    import unittest
    unittest.main(defaultTest='Validation.test_operations')
