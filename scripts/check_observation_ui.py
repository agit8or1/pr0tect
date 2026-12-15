"""Optional Chromium check of the real managed UI and observation handlers, entirely in memory."""
import json
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from playwright.sync_api import sync_playwright

from pr0tect.live import Routes
from pr0tect.managed import document
from pr0tect.service_checks import observe


def exercise(browser, kind):
    with TemporaryDirectory() as temp:
        routes = Routes('127.0.0.1', Path(temp))
        cfg = dict(name='private',kind=kind,port=8443,upstream=443,identity='origin.example',
                   host='gateway.example',address='127.0.0.2',rate=120,methods='GET POST OPTIONS',
                   allow='127.0.0.1',deny='')
        status = dict(cfg,running=True,version='initial',active=0,counts=dict(forwarded=0,blocked=0,errors=0),
                      expires=None,fingerprint=None)
        routes.items['private'] = SimpleNamespace(c=cfg,server=True,observation=None,version='initial',
                                                   status=lambda:status)
        page = browser.new_page()
        page.set_default_timeout(4000)
        errors = []
        page.on('pageerror', lambda exc: errors.append(str(exc)))

        def handle(route):
            if route.request.url == 'https://gateway.example/':
                html = document(dict(managed=True,software=None,machine=None,token='test',
                                     protection=routes.snapshot()))
                return route.fulfill(body=html,content_type='text/html')
            if route.request.url == 'https://gateway.example/api/live/application-observe':
                result = observe(routes,json.loads(route.request.post_data))
                return route.fulfill(json=result)
            route.abort()

        page.route('**/*',handle)
        page.goto('https://gateway.example/')
        click = lambda action: page.locator('[data-action="'+action+'"]').first.click()
        click('service')
        click('appCheck:private')
        page.fill('#serverBuild','15.2')
        page.fill('#clientBuild','10.0')
        click('observe:start')
        page.wait_for_selector('[data-action="observe:stop"]')
        view = page.locator('#observation')
        assert ('ActiveSync POST' if kind == 'https' else 'Paired UDP datagrams') in view.inner_text()
        click('observe:read')
        click('observe:stop')
        page.wait_for_selector('[data-action="observe:start"]')
        with page.expect_download() as download:
            click('exportObservation')
        result = json.loads(download.value.path().read_bytes())
        assert result['observation']['state']=='stopped' and not result['observation']['native_verified']
        assert not errors, errors
        page.close()


if __name__ == '__main__':
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=os.environ.get("PR0TECT_CHROMIUM"))
        for kind in ('https','tcp'):
            exercise(browser,kind)
        browser.close()
        print('Exchange and RD Gateway observation UI passed')
