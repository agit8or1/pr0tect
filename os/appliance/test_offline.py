"""Verify local rendering and ensure imports make zero browser requests."""
import os
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
import offline_report
from test_import import fixture


def test_report():
    with tempfile.TemporaryDirectory() as tmp,sync_playwright() as p:
        path=Path(tmp)/'review.html'
        path.write_text(offline_report.render())
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
        page=browser.new_page(viewport={'width':390,'height':844})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.goto(path.as_uri())
        page.on('request',lambda r:errors.append(r.url))
        for vendor in ('pfsense','opnsense'):
            page.locator('#file').set_input_files(dict(name='config.xml',mimeType='application/xml',buffer=fixture(vendor).encode()))
            page.wait_for_selector('#results',timeout=10000)
            assert vendor in page.locator('#message').inner_text().lower()
            assert 'SENSITIVE_FIXTURE' not in page.content()
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            page.click('#clear')
            assert not page.locator('#config').text_content()
        assert not errors,errors
        browser.close()
        print('Local XML checks passed with zero requests')


if __name__=='__main__':
    test_report()
