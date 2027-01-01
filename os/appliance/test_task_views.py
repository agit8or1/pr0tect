import os
from pathlib import Path
ROOT = Path(__file__).resolve().parent
def test_task_views():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as w:
        b=w.chromium.launch(executable_path=os.environ.get('CHROMIUM'),args=['--no-sandbox'])
        p=b.new_page(viewport={'width':1366,'height':768})
        p.set_default_timeout(1500)
        errors=[]
        p.on('pageerror',lambda e:errors.append(str(e)))
        p.route('**/*',lambda r:r.fulfill(content_type='text/html',body=(ROOT / 'dashboard.html').read_text().replace('/* MIGRATION */',(ROOT / 'migration.js').read_text())) if r.request.resource_type=='document' else r.abort())
        p.goto('https://test.invalid/')
        for width in [1366,390]:
            p.set_viewport_size(dict(width=width,height=768))
            for key in p.evaluate('Object.keys(tabs)'):
                p.evaluate('k=>show(k)',key)
                for pane in p.evaluate('k=>Object.keys(views[k]||{})',key):
                    p.evaluate('([k,t])=>show(k,t)',[key,pane])
                    assert p.locator('#'+key+' > [data-pane='+pane+']:visible').count(),(key,pane)
                assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),(width,key)
            print('nav',p.locator('#nav').is_visible(),p.locator('#mobileNav').is_visible(),errors)
        p.evaluate("show('zones','wireguard')")
        p.locator('#wgIP').fill('test')
        p.evaluate("show('services','dns')")
        p.go_back()
        assert p.locator('#wgIP').input_value()=='test' and p.locator('#wgIP').is_visible()
        p.keyboard.press('Control+k');p.locator('#settingsQuery').fill('leases');p.keyboard.press('Enter')
        assert p.url.endswith('/services/leases')
        p.reload();assert p.locator('#services').is_visible()
        assert not errors,errors
        p.evaluate("show('overview')")
        p.locator('#heroEvents').click()
        assert p.locator('#intelEvents').is_visible()
        p.evaluate("show('intelligence','imports')")
        p.locator('#intelLookup').click()
        assert p.locator('#lookupCve').is_visible()
        p.goto('https://test.invalid/#/__proto__/bad')
        assert p.locator('#overview').is_visible()
        assert not errors,errors
        print('Navigation smoke checks passed with API offline')

if __name__ == "__main__":
    test_task_views()
