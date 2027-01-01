"""Backend and browser regression for the Build 38 intelligence workspace."""
import json,os,sqlite3,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from playwright.sync_api import sync_playwright
import threat
from test_dashboard import go, pane

FIXTURE={
 'revision':1,'uptime':120,'mgmt':'eth0','address':'192.168.10.1/24','managementScope':'private',
 'role':'admin','updateTrust':{'sha256':'a'*64},'forward':True,'nics':[{'name':'eth0','mac':'52:54:00:00:00:01','state':'up','rx_bytes':8000000,'tx_bytes':2000000},{'name':'eth1','mac':'52:54:00:00:00:02','state':'up','rx_bytes':14000000,'tx_bytes':3300000}],
 'config':{'wan':'eth1','lan':'eth0','wanIP':'192.0.2.2/24','gateway':'192.0.2.1','lanIP':'192.168.10.1/24','nat':True,'rules':[],'forwards':[],
           'advanced':{'ipBlock':{'mode':'block','ingress':['198.51.100.0/24'],'egress':[]}}},
 'edge':{'traffic':[],'reputationEvents':['p0rep-ingress-log IN=eth1 SRC=198.51.100.10 DST=192.0.2.2 PROTO=TCP','p0rep-egress-block OUT=eth1 SRC=192.168.10.2 DST=203.0.113.5 PROTO=UDP','unrelated entry']},
 'inspection':{'state':'Disabled'},'services':{'state':'Disabled','leases':[]},'events':[],'mem':[],
 'threat':{'state':'Installed','automaticSync':False,'sources':[
   {'name':'NVD','category':'Vulnerabilities','mode':'offline snapshot','state':'Installed','count':1200,'published':'2026-12-30T00:00:00Z','lastSync':None},
   {'name':'CISA KEV','category':'Known exploitation','mode':'offline snapshot','state':'Installed','count':123,'published':'2026-12-30T00:00:00Z','lastSync':None}]},
}
class CatalogTest(unittest.TestCase):
    def test_snapshot_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'threat.db'
            meta=Path(tmp)/'threat.json'
            meta.write_text(json.dumps({'nvdYear':2026,'nvdCount':1200,'kevCount':123,'nvdModified':'2026-12-30T00:00:00Z','kevReleased':'2026-12-30T00:00:00Z','nvdSHA256':'a'*64,'kevSHA256':'b'*64}))
            with patch.object(threat,'DB',db),patch.object(threat,'META',meta):
                self.assertEqual(threat.status()['sources'][0]['state'],'Unavailable')
                db.touch()
                self.assertEqual(threat.status()['sources'][0]['state'],'Unavailable')
                with sqlite3.connect(db) as conn:
                    conn.execute('CREATE TABLE cve (id TEXT)')
                    conn.execute('CREATE TABLE kev (id TEXT)')
                result=threat.status()
                self.assertEqual(result['sources'][0]['count'],1200)
                self.assertIsNone(result['sources'][0]['lastSync'])
                self.assertFalse(result['automaticSync'])
                meta.write_text('x'*17000)
                self.assertEqual(threat.status()['sources'][1]['state'],'Unavailable')
                self.assertIsNone(threat.status()['sources'][1]['count'])

class BrowserTest(unittest.TestCase):
    def test_workstation_report_import(self):
        import time
        now=int(time.time())
        report=[dict(id='drop4',name='Spamhaus DROP IPv4',category='Malicious IP',mode='workstation report',
                     state='Reported available',count=12345,lastSync=now-60,published=now-90,stale=False)]
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
            page=browser.new_page(viewport={'width':1280,'height':800})
            errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            page.add_init_script("window.fixture="+json.dumps(FIXTURE)+";window.report="+json.dumps(report)+";window.ops=[];window.fetch=async(url,req)=>{const q=JSON.parse(req.body);ops.push(q.op);if(q.op==='threat_report_import')fixture.threat.workstation={imported:"+str(now)+",sources:report};return {ok:true,json:async()=>fixture}}")
            page.goto(Path(__file__).with_name('dashboard.html').resolve().as_uri())
            page.wait_for_function("document.querySelector('#heroCves').textContent==='1,200'")
            page.evaluate('clearInterval(timer)')
            page.click('#heroSources')
            page.locator('details').filter(has_text='Import a management-workstation source report').locator('summary').click()
            page.set_input_files('#intelReportFile',{'name':'report.json','mimeType':'application/json','buffer':json.dumps([dict(id=k,count=None,sha256=None,published=None,lastSync=None,lastAttempt=None,lastError=None) for k in threat.REPORT_SOURCES]).encode()})
            page.click('#intelReportImport')
            page.wait_for_function("document.querySelector('#intelReportStatus').textContent.includes('Firewall policy and local catalog unchanged')")
            assert '12,345' in page.inner_text('#intelFeedRows')
            assert 'Workstation reference' in page.inner_text('#intelFeedRows')
            assert 'no appliance feed sync or enforcement' in page.inner_text('#intelSyncDetail')
            assert page.evaluate('ops')==['state','threat_report_import']
            assert page.evaluate("fixture.config.advanced.ipBlock.mode")=='block'
            assert page.evaluate("getComputedStyle(document.querySelector('#intelFeedRows td:nth-child(4)')).whiteSpace")=='nowrap'
            page.evaluate("fixture.role='viewer';render(fixture)")
            assert page.is_disabled('#intelReportImport')
            page.evaluate("fixture.role='admin';fixture.managementScope='wan-recovery';render(fixture)")
            assert page.is_disabled('#intelReportImport')
            for width in (360,390,768,1024,1280):
                page.set_viewport_size({'width':width,'height':800})
                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
            assert not errors,errors
            browser.close()
    def test_intelligence_and_missing_channel(self):
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
            page=browser.new_page(viewport={'width':1440,'height':900})
            errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            page.add_init_script("""window.fixture="""+json.dumps(FIXTURE)+""";window.ops=[];window.downloadCalls=[];window.fetch=async(url,req)=>{
              if(url.startsWith('https://raw.githubusercontent.com/cisagov/')){downloadCalls.push(url);return new Response(JSON.stringify({count:1,dateReleased:'2026-12-31T00:00:00Z',vulnerabilities:[{cveID:'CVE-2026-12345'}]}),{status:200})}
              if(url.startsWith('https://raw.githubusercontent.com/')){downloadCalls.push(url);return new Response('',{status:404})}
              ops.push(JSON.parse(req.body).op);return {ok:true,json:async()=>fixture}
            }""")
            page.goto(Path(__file__).with_name('dashboard.html').resolve().as_uri())
            page.wait_for_function("document.querySelector('#heroCves').textContent==='1,200'")
            page.evaluate('clearInterval(timer)')
            assert page.inner_text('#heroKev')=='123'
            assert page.inner_text('#heroBlocked')=='1'
            assert page.inner_text('#heroObserved')=='1'
            assert page.inner_text('#protectionHeadline')=='Firewall forwarding active'
            page.locator('#overviewViews button[data-view=security]').click()
            assert 'Enforced' in page.inner_text('#securityCoverage')
            assert 'CISA KEV' in page.inner_text('#securityFeeds')
            assert '203.0.113.5' in page.inner_text('#securityEvents')
            assert not page.is_visible('[data-widget=traffic]')
            page.locator('#overviewViews button[data-view=noc]').click()
            assert page.evaluate("document.documentElement.classList.contains('noc')")
            assert page.is_visible('[data-widget=traffic]')
            page.locator('#overviewViews button[data-view=all]').click()
            assert not page.evaluate("document.documentElement.classList.contains('noc')")
            page.click('#heroSources')
            assert page.inner_text('#heading')=='Threat intelligence'
            assert page.locator('#intelFeedRows tr').count()==17
            page.click('#checkKev')
            page.wait_for_function("document.querySelector('#kevCheckStatus').textContent.includes('No catalog or firewall policy was changed')")
            assert 'upstream 1 entries' in page.inner_text('#kevCheckStatus')
            assert page.evaluate('ops')==['state']
            page.select_option('#intelCategory','Known exploitation')
            assert page.locator('#intelFeedRows tr').count()==1
            assert 'CISA KEV' in page.inner_text('#intelFeedRows')
            page.select_option('#intelCategory','all')
            page.fill('#intelSearch','spamhaus')
            assert 'Not integrated' in page.inner_text('#intelFeedRows')
            page.fill('#intelSearch','')
            pane(page,'Reputation events');page.select_option('#intelEventFilter','block')
            assert page.locator('#intelEventRows tr').count()==1
            assert '203.0.113.5' in page.inner_text('#intelEventRows')
            pane(page,'Import & lookup');page.set_input_files('#intelFile',{'name':'invalid.txt','mimeType':'text/plain','buffer':b'0.0.0.0/0'})
            page.click('#intelImport')
            page.wait_for_function("document.querySelector('#intelImportStatus').textContent.includes('Invalid IPv4')")
            assert page.evaluate('read().advanced.ipBlock.mode')=='block'
            page.set_input_files('#intelFile',{'name':'reviewed.txt','mimeType':'text/plain','buffer':b'# review fixture\n203.0.113.11\n203.0.113.11/32\n'})
            page.select_option('#intelDirection','egress')
            page.click('#intelImport')
            page.wait_for_function("document.querySelector('#intelImportStatus').textContent.includes('live policy is unchanged')")
            assert page.evaluate('read().advanced.ipBlock')=={'mode':'log','ingress':['198.51.100.0/24'],'egress':['203.0.113.11/32']}
            assert page.evaluate('fixture.config.advanced.ipBlock.mode')=='block'
            assert page.evaluate('ops')==['state']
            go(page,'updates');assert page.inner_text('#updateTrustFingerprint')=='a'*64;page.click('#githubUpdate')
            page.wait_for_function("document.querySelector('#githubStatus').textContent.includes('No signed stable update channel')")
            assert page.evaluate('downloadCalls.length')==2 and page.evaluate('ops')==['state']
            assert 'ISO cannot be used' in page.inner_text('#githubStatus')
            page.evaluate("fixture.role='viewer';render(fixture)")
            go(page,'intelligence');assert page.is_disabled('#intelImport')
            page.evaluate("fixture.role='admin';fixture.managementScope='wan-recovery';render(fixture)")
            assert page.is_disabled('#intelImport')
            page.evaluate("fixture.threat={sources:[],automaticSync:false};fixture.forward=false;render(fixture)")
            assert page.inner_text('#heroCves')=='—'
            assert 'Configured / inactive' in page.inner_text('#intelFeedRows')
            for width in (360,390,768,1024,1440):
                page.set_viewport_size({'width':width,'height':900})
                go(page,'intelligence')
                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
                go(page,'overview')
                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
            assert not errors,errors
            browser.close()
if __name__=='__main__': unittest.main()
