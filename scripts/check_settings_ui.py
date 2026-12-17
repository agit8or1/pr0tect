"""Browser-only local fixture using real settings handlers and temporary state."""
import asyncio
from contextlib import closing
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from playwright.async_api import async_playwright, expect
from pr0tect import access, managed, operators
from pr0tect.management import Sessions, Security


async def check():
    with TemporaryDirectory() as folder, patch.object(managed,'configure'), patch.object(managed,'installed',return_value=None):
        root = Path(folder)
        app = managed.GatewayAdmin(root,root/'listeners')
        app.url = 'https://gateway.example'
        app.authorization = Sessions(root/'operators.sqlite')
        app.authorization.csrf = app.token
        app.authorization.security = Security(root/'security.json')
        seed = secrets.token_bytes(20)
        with closing(operators.connect(app.authorization.db)) as db, db:
            access.register(db,access.Login(operators.TENANT,'tester',secrets.token_urlsafe(24),
                                            access.totp(seed,access._now()//30)),seed)
        from pr0tect.customers import Customers
        app.customers=Customers(app,root/'listeners')
        folder = root/'usr/share/modsecurity-crs/rules'
        folder.mkdir(parents=True)
        (folder/'REQUEST-932-test.conf').write_text(
            "SecRule x y \"id:932100,msg:'Sample CVE-2020-12345',tag:'attack-rce'\"\n"
            "SecRule x y \"id:932101,msg:'Example',tag:'attack-sqli'\"\n")
        app.settings.load_catalog(root)
        checks = asyncio.Queue()
        async def request(action, ticket, **kwargs):
            assert action in ('check','install')
            async with app.software.lock:
                return await checks.get()
        app.software = SimpleNamespace(status=lambda:dict(current='a'*40,channel='main',
            restart=False,rollback=None,trust='development'),request=request,lock=asyncio.Lock(),progress=None)
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=os.getenv('PR0TECT_CHROMIUM'))
            page = await browser.new_page()
            page.set_default_timeout(5000)
            errors = []
            activity = []
            page.on('pageerror',lambda e:errors.append(str(e)))
            actor='tester'
            async def handle(route):
                req = route.request
                if not req.url.startswith(app.url+'/'):
                    return await route.abort()
                headers = [(k.encode(),v.encode()) for k,v in req.headers.items()]
                head = SimpleNamespace(method=req.method.encode(),target=req.url[len(app.url):].encode(),headers=headers)
                message = SimpleNamespace(session_key=b'test',operator=actor,head=head,body=req.post_data_buffer or b'')
                if head.target==b'/api/security/activity':
                    activity.append(head.method)
                if head.target.startswith(b'/api/security/'):
                    kind,body = app.authorization.controls(message,'127.0.0.1',None,'tester')
                else:
                    kind,body = await app.route(message)
                await route.fulfill(content_type=kind,body=body)
            await page.route('**/*',handle)
            await page.goto(app.url+'/')
            async def click(key):
                await page.locator('[data-action="'+key+'"]').first.click()
            for width,height in [(1280,600),(1024,660),(390,690)]:
                await page.set_viewport_size(dict(width=width,height=height))
                if width<946:
                    await page.locator('#toggle').click()
                assert await page.evaluate("parseFloat(getComputedStyle(document.documentElement).fontSize)<=14")
                assert await page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                version = page.locator('#gatewayBuild')
                await expect(version).to_have_text('v'+managed.__version__)
                await expect(version).to_be_in_viewport(ratio=1)
                await page.locator('#navigation').evaluate('n=>n.scrollTop=n.scrollHeight')
                await expect(version).to_be_in_viewport(ratio=1)
                if width<946:
                    await page.keyboard.press('Escape')
            await page.set_viewport_size(dict(width=1366,height=768))
            await click('software')
            await expect(page.locator('#gatewayView')).not_to_contain_text('Installation history')
            for reply, label in [
                    (dict(state='current'),'Installed files match the published package on main. This check excludes unpublished changes and other branches.'),
                    (dict(state='error',message='Unable to connect'),'Unable to connect'),
                    (dict(state='review',revision='b'*40,package_sha256='c'*64,operation='install',ticket='test'),
                     'Review GitHub build')]:
                await click('software:check')
                await expect(page.locator('#updateStatus')).to_contain_text('Checking GitHub')
                await checks.put(reply)
                await expect(page.locator('#gatewayView')).to_contain_text(label)
                await expect(page.locator('#gatewayView')).to_contain_text('Last GitHub check')
            app.software.progress='Testing the candidate gateway'
            await click('software:install')
            status=page.locator('#updateStatus')
            await expect(status).to_have_text(app.software.progress)
            spinner=page.locator('.updateActivity span')
            await expect(spinner).to_have_css('animation-name','upgradeSpin')
            await page.emulate_media(reduced_motion='reduce')
            await expect(spinner).to_have_css('animation-name','none')
            app.software.progress='Testing the WAF worker and local rules'
            await expect(status).to_have_text(app.software.progress)
            await checks.put(dict(state='error',message='Candidate test failed'))
            await expect(status).to_have_text('Candidate test failed')
            await expect(spinner).to_have_count(0)
            await page.emulate_media(reduced_motion='no-preference')
            await click('software:check')
            await checks.put(reply)
            await click('software:cancel')
            await click('dashboard')
            await click('prefs:catalog')
            await click('prefs:rce')
            await expect(page.locator('#filterSignatures')).to_be_visible()
            await click('prefs:cve')
            await expect(page.locator('.sigRow')).to_have_count(1)
            await page.fill('#filterSignatures','cve-2020-12345')
            await expect(page.locator('#sigCount')).to_have_text('1')
            await page.fill('#filterSignatures','missing')
            await expect(page.locator('#sigEmpty')).to_be_visible()
            await click('prefs:catalog')
            await page.select_option('#sigCategory','sqli')
            await expect(page.locator('.sigRow:visible')).to_contain_text('932101')
            await click('settings')
            await page.fill('#inviteName','second')
            await click('account:invite')
            await expect(page.locator('#inviteLink')).to_be_visible()
            await click('prefs:ai')
            await page.fill('#prefSecret','test-secret')
            await page.select_option('#prefEnabled','on')
            await click('prefSave:ai')
            await expect(page.locator('#prefSecret')).to_have_attribute('placeholder','Saved · leave blank to retain')
            assert 'test-secret' not in await page.content()
            with patch('pr0tect.gateway_settings.post',return_value='OK') as probe:
                await click('prefSave:ai-check')
                await expect(page.locator('#aiHealth')).to_contain_text('Connected')
                assert probe.call_args.args[1]['messages'][0]['content']=='Respond with OK.'
            await click('prefs:alerts')
            await page.fill('#alertThreshold','25')
            await click('prefSave:alerts')
            await expect(page.locator('#prefMessage')).to_have_text('')
            await click('service')
            await click('prefs:tls')
            await expect(page.locator('#prefBody')).to_contain_text('Front-end TLS')
            await click('rules')
            await click('prefs:custom')
            await expect(page.locator('#prefBody')).to_contain_text('Create a blocking signature')
            await click('settings')
            await click('security')
            await expect(page.locator('#gatewayView')).to_contain_text('Network access')
            await expect(page.locator('#sec-idle')).to_have_value('60')
            await page.select_option('#sec-idle','120')
            await click('security:save')
            await expect(page.locator('#toast')).to_contain_text('Security settings saved')
            assert app.authorization.security.policy.config['idle']==120
            assert activity and all(method==b'POST' for method in activity)
            assert app.settings.config['threshold']==25 and not errors,errors
            await page.evaluate('window.sameGateway = true')
            await page.locator('nav [data-action="customers"]').click()
            await expect(page.locator('nav .active')).to_have_attribute('data-action','customers')
            await expect(page.locator('#gatewayBuild')).to_be_visible()
            assert await page.evaluate('window.sameGateway') and page.url==app.url+'/customers'
            await page.get_by_text('Add customer',exact=True).click()
            create=page.locator('form[data-kind="create"]')
            await create.locator('[name=id]').fill('west')
            await create.locator('[name=name]').fill('Western office')
            await create.locator('button').click()
            await expect(page.locator('h2').filter(has_text='Western office')).to_be_visible()
            await page.select_option('#scope','west')
            await page.get_by_text('Customer settings',exact=True).click()
            await page.fill('form[data-kind=policy] [name=rate]','75')
            await page.get_by_text('Save policy',exact=True).click()
            await expect(page.locator('form[data-kind=policy] [name=rate]')).to_have_value('75')
            app.software=None
            await page.reload()
            await page.select_option('#scope','west')
            await expect(page.locator('form[data-kind=policy] [name=rate]')).to_have_value('75')
            assert app.customers.customer('west')['policy']['rate']==75
            await expect(page.locator('nav .active')).to_have_attribute('data-action','customers')
            await page.select_option('#scope','')
            if os.getenv('PR0TECT_CUSTOMER_CAPTURE'):
                await page.screenshot(path=os.environ['PR0TECT_CUSTOMER_CAPTURE'])
            await page.set_viewport_size(dict(width=390,height=740))
            assert await page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            await page.locator('#toggle').click()
            await page.locator('nav [data-action="dashboard"]').click()
            await expect(page.locator('.opsHead')).to_be_visible()
            assert page.url==app.url+'/'
            await page.locator('.opsHead [data-action="customers"]').click()
            await expect(page.locator('#scope')).to_be_visible()
            await page.get_by_text('Customer settings',exact=True).first.click()
            assert await page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert not errors,errors
            # Use a real scoped account in the disposable operator database.
            seed=secrets.token_bytes(20)
            with closing(operators.connect(app.authorization.db)) as db,db:
                access.register(db,access.Login(operators.TENANT,'reader',secrets.token_urlsafe(24),
                                                access.totp(seed,access._now()//30)),seed)
            app.customers.assign('reader','auditor',['west'],'tester')
            actor='reader'
            await page.goto(app.url+'/')
            await expect(page.locator('nav [data-tenant="west"]')).to_be_visible()
            await expect(page.locator('#scope option')).to_have_count(2)
            await expect(page.locator('[data-tenant="default"], [data-action="settings"], form[data-kind]')).to_have_count(0)
            await page.locator('nav [data-tenant="west"]').click()
            await expect(page.locator('#scope')).to_have_value('west')
            await expect(page.locator('h2')).to_contain_text('Western office')
            assert await page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            await page.set_viewport_size(dict(width=1280,height=720))
            await expect(page.locator('nav [data-tenant="west"]')).to_be_visible()
            await page.locator('#theme').click()
            await expect(page.locator('form[action="/logout"] button')).to_be_visible()
            assert not errors,errors
            await browser.close()


if __name__ == '__main__':
    asyncio.run(check())
