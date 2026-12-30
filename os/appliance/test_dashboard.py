"""Optional Playwright regression. Loads only the local dashboard with a stub API."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright


def test_refresh():
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
        page=browser.new_page(viewport={'width':390,'height':844})
        errors=[]
        page.on('pageerror',lambda e: errors.append(str(e)))
        page.add_init_script("""window.ops=[];
        window.fetch=async (url,req)=>{
          const {op}=JSON.parse(req.body);ops.push(op);
          if(op==='state' && ops.length>1)await new Promise(r=>window.resume=r);
          return {ok:true,json:async()=>({revision:3,remaining:op==='state'?90:0,
            nics:[],mgmt:'eth0',address:'10.0.2.15/24',edge:{traffic:[]},
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},
            events:[],mem:[],uptime:60})}
        }""")
        page.goto(Path(__file__).with_name('dashboard.html').resolve().as_uri())
        page.wait_for_selector('#keep',timeout=5000)
        page.evaluate('clearInterval(timer)')
        page.click('#refresh')
        page.click('#keep')
        assert page.evaluate('ops')==['state','state']
        page.evaluate('resume()')
        page.wait_for_selector('#trial',state='hidden',timeout=5000)
        assert page.evaluate('ops')==['state','state','confirm']
        for tab in page.evaluate('Object.keys(tabs)'):
            page.click('#go'+tab)
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),tab
        assert not errors,errors
        browser.close()


if __name__=='__main__':
    test_refresh()
    print('Refresh collision and mobile checks passed')
