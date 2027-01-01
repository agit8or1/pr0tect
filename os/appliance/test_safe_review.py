"""Offline browser regression for before/after review and stale draft recovery."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parent


def test_safe_review():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get('CHROMIUM'), args=['--no-sandbox'])
        page = browser.new_page(viewport={'width': 1366, 'height': 768})
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.add_init_script("""window.ops=[];window.offline=false;window.failApply=false;
          window.fixture={revision:1,uptime:60,mgmt:'eth2',address:'192.0.2.10/24',
            role:'admin',managementScope:'private',forward:true,remaining:0,
            nics:['eth0','eth1','eth2'].map((name,i)=>({name,mac:'02:00:00:00:00:0'+i,state:'up',rx_bytes:0,tx_bytes:0})),
            config:{wan:'eth0',wanIP:'198.51.100.2/24',lan:'eth1',lanIP:'192.0.2.1/24',
              gateway:'198.51.100.1',nat:true,rules:[{zone:'LAN',to:'WAN',action:'accept',proto:'tcp',source:'192.0.2.0/24',dest:'0.0.0.0/0',port:443,via:'all',log:false,schedule:''}],
              forwards:[],backups:[],static:[]},edge:{traffic:[]},inspection:{state:'Disabled'},
            services:{state:'Disabled',leases:[]},events:[],mem:[]};
          window.fetch=async (url,req)=>{
            const q=JSON.parse(req.body);ops.push(q.op);
            if(q.op==='state'&&offline)throw Error('Fixture offline');
            if(q.op==='preview')return {ok:true,json:async()=>({policy:'validated fixture policy'})};
            if(q.op==='apply'){
              if(failApply)throw Error('Fixture lost response');
              fixture.config=q.config;fixture.revision++;fixture.remaining=120;
            }
            return {ok:true,json:async()=>structuredClone(fixture)};
          };""")
        html = (ROOT / 'dashboard.html').read_text().replace('/* MIGRATION */', (ROOT / 'migration.js').read_text())
        page.route('**/*', lambda r: r.fulfill(content_type='text/html', body=html) if r.request.resource_type == 'document' else r.abort())
        page.goto('https://test.invalid/')
        expect(page.locator('#fresh')).to_have_text('Live')
        page.evaluate('clearInterval(timer)')
        page.evaluate("show('network','ports')")
        page.locator('#gateway').fill('198.51.100.9')
        page.locator('#preview').click()
        expect(page.locator('#review')).to_be_visible()
        row = page.locator('#reviewRows tr').filter(has_text='WAN gateway')
        expect(row).to_contain_text('198.51.100.1')
        expect(row).to_contain_text('198.51.100.9')
        expect(page.locator('#reviewRisk')).to_contain_text('Management access may be interrupted')
        expect(page.locator('#reviewTechnical')).not_to_have_attribute('open', '')
        assert page.evaluate('ops') == ['state', 'preview']
        for width in (390, 1366):
            page.set_viewport_size({'width': width, 'height': 768})
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        # A new live revision must invalidate the review, but preserve input.
        page.evaluate("fixture.revision=2;fixture.config.gateway='198.51.100.3';render(structuredClone(fixture))")
        expect(page.locator('#preview')).to_be_disabled()
        expect(page.locator('#apply')).to_be_disabled()
        expect(page.locator('#review')).to_be_hidden()
        expect(page.locator('#reviewBlocked')).to_contain_text('live configuration changed')
        expect(page.locator('#gateway')).to_have_value('198.51.100.9')
        assert page.evaluate("ops.filter(x=>x==='apply').length") == 0
        # Explicit discard reloads the live configuration, then a corrected draft can be reviewed.
        page.locator('#discard').click()
        expect(page.locator('#gateway')).to_have_value('198.51.100.3')
        page.evaluate("show('firewall')")
        page.locator('#rules [data-key=port]').fill('8443')
        page.locator('#preview').click()
        row = page.locator('#reviewRows tr').filter(has_text='Firewall rules')
        expect(row).to_contain_text('1 entry')
        expect(row).to_contain_text('contents changed')
        # Failed state refresh cannot leave a reviewed candidate actionable.
        page.evaluate('offline=true;refresh()')
        expect(page.locator('#reviewBlocked')).to_contain_text('unavailable or stale')
        expect(page.locator('#review')).to_be_hidden()
        expect(page.locator('#preview')).to_be_disabled()
        expect(page.locator('#rules [data-key=port]')).to_have_value('8443')
        page.evaluate('offline=false;refresh()')
        expect(page.locator('#preview')).to_be_enabled()
        page.locator('#preview').click()
        expect(page.locator('#review')).to_be_visible()
        # Lost apply acknowledgement: no second blind application.
        page.evaluate('failApply=true')
        page.locator('#apply').click()
        expect(page.locator('#notice')).to_contain_text('Apply outcome unconfirmed')
        expect(page.locator('#preview')).to_be_disabled()
        expect(page.locator('#apply')).to_be_disabled()
        expect(page.locator('#rules [data-key=port]')).to_have_value('8443')
        page.evaluate('failApply=false;refresh()')
        expect(page.locator('#preview')).to_be_enabled()
        page.locator('#preview').click()
        page.locator('#apply').click()
        expect(page.locator('#trial')).to_be_visible()
        expect(page.locator('#trial')).to_contain_text('Check required LAN, WAN and management paths')
        assert page.evaluate("ops.filter(x=>x==='apply').length") == 2
        assert page.evaluate("ops.filter(x=>x==='confirm').length") == 0
        # Viewer and WAN-recovery do not receive an enabled review control.
        page.evaluate("fixture.remaining=0;fixture.role='viewer';render(structuredClone(fixture),true);show('network')")
        expect(page.locator('#preview')).to_be_disabled()
        page.evaluate("fixture.role='admin';fixture.managementScope='wan-recovery';render(structuredClone(fixture),true)")
        expect(page.locator('#preview')).to_be_disabled()
        assert not errors, errors
        browser.close()
        print('Safe review: before/after, revision conflict, offline, uncertain apply, trial, role and mobile checks passed')


if __name__ == '__main__':
    test_safe_review()
