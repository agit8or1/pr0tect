"""Optional Chromium integration test. Requires Playwright and system Chromium."""
from types import SimpleNamespace
import os
import shutil
import unittest

from playwright.async_api import async_playwright, expect
from lab_support import Account
from pr0tect.dashboard import Dashboard
from pr0tect.lab import rehearsal
import test_web_services as fixtures


class Wizard(fixtures.WebTests):
    async def test_browser(self):
        async def guard(message, peer):
            return None

        state = self.root / 'atlas'
        with Account(state).open() as inventory, self.isolated():
            async with rehearsal(state, inventory) as gateway, async_playwright() as pw:
                app = Dashboard(gateway, disposable=True)
                app.web = self.web
                app.authorization = SimpleNamespace(guard=guard)
                app.service_plan = self.root / 'services.json'
                await app.warmup()
                await app.start(0)
                browser = await pw.chromium.launch(executable_path=os.getenv("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium"))
                try:
                    page = await browser.new_page()
                    errors = []
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    page.set_default_timeout(4000)
                    await page.goto(app.url)
                    self.assertFalse(errors, errors)
                    await expect(page.get_by_text('No services connected')).to_be_visible()
                    await page.get_by_text('+ Add service', exact=True).click()
                    await page.set_viewport_size(dict(width=390,height=844))
                    self.assertTrue(await page.locator('#workspacePage').evaluate('e=>e.scrollWidth<=e.clientWidth+1'))
                    for name in ['Host', 'Address', 'Listen']:
                        if name == 'Listen':
                            await page.locator('#webFields summary').click()
                        await page.locator('#w'+name).fill(self.cfg[name.lower()])
                    for name in ['Cert', 'Key', 'CA']:
                        await page.locator('#w'+name).set_input_files(dict(name=name+'.pem',
                            mimeType='text/plain', buffer=self.cfg[name.lower()].encode()))
                    await page.locator('#wMode').select_option('block')
                    await page.locator('#wPort').fill(fixtures.free_port())
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Could not reach')
                    await expect(page.locator('#wHost')).to_have_value(self.cfg['host'])
                    await page.locator('#wPort').fill(self.cfg['port'])
                    await page.get_by_text('Check connection', exact=True).click()
                    await expect(page.locator('#webReview')).to_contain_text('HTTP 200')
                    await page.set_viewport_size(dict(width=1280,height=800))
                    await page.get_by_text('Start blocking', exact=True).click()
                    await expect(page.locator('#webMessage')).to_contain_text('Listener started')
                    self.assertIn(b'200 OK', await self.request())
                    self.assertIn(b'403 Refused', await self.request('POST'))
                    await page.get_by_text('Refresh', exact=True).click()
                    await expect(page.locator('dt', has_text='Blocked by policy').locator('..').locator('dd')).to_have_text('1')
                    await page.reload()
                    await expect(page.get_by_text('Blocking', exact=True)).to_be_visible()
                    self.assertFalse(errors, errors)
                finally:
                    await browser.close()
                    app.web = None
                    await app.close()


if __name__ == '__main__':
    unittest.main()
