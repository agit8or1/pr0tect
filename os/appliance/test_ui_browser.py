"""Real Chromium navigation, form submissions and management dashboard over loopback TLS."""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright
from test_ui import fixture


def test_login():
    with fixture(dashboard=True) as f, sync_playwright() as p:
        payload=json.dumps(dict(revision=1,uptime=10,role='admin',operator='admin',expires=60,
            forward=False,mgmt='eth0',address='172.29.80.50/24',nics=[dict(name='eth0',mac='02:00:00:00:00:01',state='up')],
            preferences=dict(name='Fixture',site='Lab',minutes=15,idle=5,refresh=8,memory=85,failures=3),
            accounts=[dict(name='admin',role='admin',enabled=True,mfa=False)],
            incidents=dict(memory=42,open=[],history=[]),
            inspection=dict(state='Disabled'),services=dict(state='Disabled',leases=[]),
            events=[],edge=dict(traffic=[]),mem=[])).encode()
        f.channel.recv.side_effect=lambda n,*a:len(payload).to_bytes(4,'big') if n==4 else payload
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
        # The disposable server uses a self-signed certificate; independent
        # HTTP tests check the certificate via a scoped trust store.
        context=browser.new_context(ignore_https_errors=True,viewport={'width':390,'height':844})
        page=context.new_page()
        page.set_default_timeout(5000)
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.goto(f.url)
        assert page.title()=='Sign in · pr0tect OS'
        assert page.input_value('#username')=='admin'
        assert not page.is_visible('#nav')
        previews=os.environ.get('PR0TECT_UI_PREVIEW_DIR')
        if previews:
            target=Path(previews);target.mkdir(parents=True,exist_ok=True)
            page.set_viewport_size({'width':1440,'height':900})
            page.screenshot(path=target/'sign-in.png',full_page=True)
            page.set_viewport_size({'width':390,'height':844})
        page.click('summary')
        assert 'certificate fingerprint' in page.inner_text('details')
        page.fill('#password','incorrect test password')
        with page.expect_response(lambda r:r.url==f.url+'/login' and r.request.method=='POST') as login_response:
            page.get_by_role('button',name='Sign in').click()
        assert login_response.value.status==401,('Incorrect-credential response',login_response.value.status)
        page.get_by_role('alert').wait_for()
        assert 'Sign-in failed' in page.get_by_role('alert').inner_text()
        assert not page.input_value('#password')
        page.fill('#password',f.password)
        with page.expect_response(lambda r:r.url==f.url+'/login' and r.request.method=='POST') as login_response:
            page.get_by_role('button',name='Sign in').click()
        assert login_response.value.status==303,('Correct-credential response',login_response.value.status)
        page.wait_for_selector('#gooverview')
        page.wait_for_function("document.querySelector('#fresh').textContent==='Live'")
        assert page.inner_text('#routingStatus')=='Management only'
        assert 'Routing needs two separate' in page.inner_text('#onboardDetail')
        assert page.inner_text('#startSetup')=='View setup guide'
        assert f.channel.sendall.called
        assert page.evaluate("document.cookie.indexOf('__Host-pr0tect')===-1")
        page.select_option('#jumpTo','prefs')
        assert page.inner_text('#heading')=='Settings'
        hint=page.locator('#optminutes').locator('xpath=../..').locator('button')
        hint.click()
        assert 'automatically' in page.locator('#'+page.get_attribute('#optminutes','aria-describedby')).inner_text()
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        assert not errors, errors
        if previews:
            page.select_option('#jumpTo','overview')
            page.screenshot(path=target/'dashboard-mobile.png',full_page=True)
            page.set_viewport_size({'width':1440,'height':900})
            assert page.evaluate("document.querySelector('#goupdates').getBoundingClientRect().bottom<=document.querySelector('#nav').getBoundingClientRect().bottom")
            page.screenshot(path=target/'dashboard-desktop.png',full_page=True)
        browser.close()


if __name__=='__main__':
    test_login()
    print('Loopback HTTPS browser login, retry, dashboard and field help passed')
