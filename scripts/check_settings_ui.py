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
        app.settings.load_catalog()
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=os.getenv('PR0TECT_CHROMIUM'))
            page = await browser.new_page()
            page.set_default_timeout(5000)
            errors = []
            page.on('pageerror',lambda e:errors.append(str(e)))
            async def handle(route):
                req = route.request
                if not req.url.startswith(app.url+'/'):
                    return await route.abort()
                headers = [(k.encode(),v.encode()) for k,v in req.headers.items()]
                head = SimpleNamespace(method=req.method.encode(),target=req.url[len(app.url):].encode(),headers=headers)
                message = SimpleNamespace(operator='tester',head=head,body=req.post_data_buffer or b'')
                if head.target.startswith(b'/api/security/'):
                    kind,body = app.authorization.controls(message,'127.0.0.1',None,'tester')
                else:
                    kind,body = await app.route(message)
                await route.fulfill(content_type=kind,body=body)
            await page.route('**/*',handle)
            await page.goto(app.url+'/')
            async def click(key):
                await page.locator('[data-action="'+key+'"]').first.click()
            await click('prefs:rce')
            await expect(page.locator('#filterSignatures')).to_be_visible()
            await click('prefs:users')
            await page.fill('#inviteName','second')
            await click('account:invite')
            await expect(page.locator('#inviteLink')).to_be_visible()
            await click('prefs:ai')
            await page.fill('#prefSecret','test-secret')
            await page.select_option('#prefEnabled','on')
            await click('prefSave:ai')
            await expect(page.locator('#prefSecret')).to_have_attribute('placeholder','Saved · leave blank to retain')
            assert 'test-secret' not in await page.content()
            await click('prefs:alerts')
            await page.fill('#alertThreshold','25')
            await click('prefSave:alerts')
            await expect(page.locator('#prefMessage')).to_have_text('')
            await click('prefs:tls')
            await expect(page.locator('#prefBody')).to_contain_text('Front-end TLS')
            await click('prefs:custom')
            await expect(page.locator('#prefBody')).to_contain_text('Create a blocking signature')
            await click('security')
            await expect(page.locator('#gatewayView')).to_contain_text('Network access')
            assert app.settings.config['threshold']==25 and not errors,errors
            await browser.close()


if __name__ == '__main__':
    asyncio.run(check())
