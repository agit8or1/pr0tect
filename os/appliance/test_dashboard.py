"""Optional Playwright regression. Loads only the local dashboard with a stub API."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright


def go(page,tab):
    if page.is_visible('#jumpTo'):
        page.select_option('#jumpTo',tab)
        # A select's change event only fires when the selection changes.
        if page.get_attribute('#go'+tab,'aria-current') != 'page':
            raise AssertionError('Mobile navigation failed: '+tab)
    else:
        if not page.is_visible('#go'+tab):
            page.locator('#go'+tab).locator('xpath=..').locator('summary').click()
        page.click('#go'+tab)


def pane(page,name):
    page.locator('#workViews').get_by_role('button',name=name,exact=True).click()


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
            go(page,tab)
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),tab
        go(page,'overview')
        assert page.inner_text("#fresh")=="Live"
        page.evaluate("lastSample=Date.now()-30000;tick()")
        assert page.inner_text("#fresh")=="Stale data"
        page.click("#healthGrid button")
        assert page.get_attribute("#gonetwork","aria-current")=="page"
        page.click("#theme")
        assert page.inner_text("#theme")=="Dark mode"
        assert page.evaluate("ops")==["state","state","confirm"]
        assert not errors,errors
        browser.close()


def test_overview():
    """Exercise both WAN cards without contacting the network or mutating a draft."""
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':1440,'height':960})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""()=>{
          window.calls=0;
          window.fixture={revision:1,uptime:60,mgmt:'eth0',address:'10.0.2.15/24',
            nics:['eth1','eth2'].map(name=>({name,state:'up',rx_bytes:0,tx_bytes:0})),
            config:{wan:'eth1',wanIP:'192.168.44.2/24',lan:'eth3',lanIP:'10.44.10.1/24',gateway:'192.168.44.1',rules:[],forwards:[],
              backups:[{nic:'eth2',gateway:'10.44.0.2'}]},
            health:{samples:[4,4],active:0,history:[]},edge:{traffic:[]},
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},
            events:['<b>untrusted</b>'],mem:[]};
          window.fetch=async()=>{calls++;return {ok:true,json:async()=>fixture}};
        }""")
        page.set_content(Path(__file__).with_name('dashboard.html').read_text())
        page.evaluate("clearInterval(timer)")
        assert page.locator('#healthGrid canvas').count()==2
        assert page.inner_text('#recent')=='<b>untrusted</b>'
        assert page.evaluate("bytes(2**30)")=='1.0 GiB'
        page.evaluate("fixture.uptime+=8;fixture.nics[0].rx_bytes=8000000;render(fixture)")
        assert '8.00 Mbps' in page.inner_text('#healthGrid')
        page.evaluate("fixture.nics[1].rx_bytes=null;render(fixture)")
        assert 'Traffic counters unavailable' in page.inner_text('#healthGrid')
        page.evaluate("fixture.nics[1].rx_bytes=0;render(fixture)")
        assert page.inner_text('#wanNodeAddress')=='192.168.44.2/24'
        assert 'Static' in page.inner_text('#wanNodeDetails')
        assert page.inner_text('#lanNodeAddress')=='10.44.10.1/24'
        assert page.inner_text('#adminNodeAddress')=='10.0.2.15/24'
        page.click('#overviewInterfaces')
        assert page.inner_text('#heading')=='Interfaces'
        assert page.evaluate('calls')==1
        assert page.locator('#adapterInventory tr').count()==2
        assert 'Backup WAN' in page.inner_text('#adapterInventory')
        pane(page,'VLANs');assert page.is_visible('#newVlan')
        page.click('#moreGateways')
        assert page.inner_text('#heading')=='Gateways & routes'
        go(page,'network')
        page.fill('#gateway','192.168.44.33')
        page.click('#theme')
        assert page.input_value('#gateway')=='192.168.44.33'
        assert page.evaluate("dirty && calls===1 && series.get('eth1').length===2")
        page.evaluate("fixture.uptime+=8;fixture.nics[0].rx_bytes=0;render(fixture)")
        assert page.evaluate("series.get('eth1').length===1")
        page.evaluate("fixture.uptime+=32;render(fixture)")
        assert page.evaluate("series.get('eth2').length===1")
        page.evaluate("fixture.config.backups=[];render(fixture)")
        assert page.evaluate("!series.has('eth2')")
        for width in (360,768,1024,1440):
            page.set_viewport_size({'width':width,'height':900})
            for tab in ('overview','network','gateways','firewall','services'):
                go(page,tab)
                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),(tab,width)
        assert not errors,errors
        browser.close()



def test_management():
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':360,'height':800})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""()=>{
          window.calls=[];
          const issue={id:1,message:'<b>link down</b>',level:'critical',at:100};
          window.fixture={revision:1,uptime:60,mgmt:'eth0',address:'10.0.2.15/24',
            nics:[],edge:{traffic:[]},role:'admin',operator:'admin',expires:900,
            preferences:{name:'Edge',site:'Lab',minutes:15,idle:5,refresh:8,memory:85,failures:3},
            accounts:[{name:'admin',role:'admin',enabled:true,mfa:true},
                      {name:'casey',role:'viewer',enabled:true,mfa:true}],
            incidents:{memory:42,open:[issue],history:[issue]},
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},events:[],mem:[]};
          window.fetch=async(url,req)=>{
            const {op,config}=JSON.parse(req.body);calls.push(op);
            if(op==='preferences')fixture.preferences=config.value;
            if(op==='ack'&&config===1)issue.ack='admin';
            if(op==='account'&&config.name==='casey'&&config.action==='disable')fixture.accounts[1].enabled=false;
            return {ok:true,json:async()=>fixture}
          }
        }""")
        page.set_content(Path(__file__).with_name('dashboard.html').read_text())
        page.evaluate("clearInterval(timer)")
        for tab in ('prefs','people','alerts','overview'):
            go(page,tab)
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),tab
        assert page.inner_text('#alarm').startswith('<b>link down</b>')
        page.click('#alarm')
        page.fill('#findLog','nomatch')
        assert 'No matching' in page.inner_text('#incidentList')
        page.fill('#findLog','link')
        page.click('#incidentList button')
        assert 'Seen by admin' in page.inner_text('#incidentList')
        assert '1 active' in page.inner_text('#statusLink')
        go(page,'prefs')
        page.fill('#optname','West')
        page.click('#refresh')
        assert page.input_value('#optname')=='West'
        page.click('#savePrefs')
        assert page.inner_text('#identity')=='West / Lab'
        go(page,'people')
        page.once('dialog',lambda d:d.accept())
        page.click('#userList button')
        assert 'Disabled' in page.inner_text('#userList')
        assert page.evaluate('calls')==['state','ack','state','preferences','account']
        page.evaluate("fixture.role='viewer';fixture.accounts=[];render(fixture)")
        assert page.is_disabled('#savePrefs') and page.is_disabled('#install')
        assert not page.inner_text('#userList')
        assert not errors,errors
        browser.close()


def test_rc1_operator_guidance():
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':390,'height':844})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""()=>{window.ops=[];
          window.fixture={revision:1,uptime:60,mgmt:'eth0',address:'10.0.2.15/24',
            nics:['eth0','eth1','eth2'].map(name=>({name,state:'up',mac:'52:54:00:00:00:0'+name.slice(-1)})),
            role:'admin',edge:{traffic:['pr0tect-1-accept IN=eth2 OUT=eth1 SRC=172.20.10.2 DST=192.0.2.1 PROTO=TCP SPT=50001 DPT=443','pr0tect-2-drop IN=eth2 OUT=eth1 SRC=172.20.10.3 DST=192.0.2.1 PROTO=UDP DPT=53 <b>literal</b>']},
            neighbors:[{interface:'eth2',host:'172.20.10.3',mac:'52:54:00:00:00:03',state:'STALE'}],
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[{address:'172.20.10.2',mac:'52:54:00:00:00:02',expires:1800000000}]},
            events:[],mem:[]};
          window.fetch=async(url,req)=>{ops.push(JSON.parse(req.body).op);return {ok:true,json:async()=>fixture}}
        }""")
        page.set_content(Path(__file__).with_name('dashboard.html').read_text())
        page.evaluate("clearInterval(timer)")
        page.click('#startSetup')
        assert page.inner_text('#setupProgress')=='Step 1 of 4'
        assert page.locator('#setupCabling tr').count()==3
        assert 'Management' in page.inner_text('#setupCabling')
        page.click('#setupConfigure')
        assert page.inner_text('#heading')=='Interfaces'
        page.check('#enabled');page.select_option('#wan','eth1');page.select_option('#lan','eth2')
        go(page,'setup');assert '✓ Distinct adapters' in page.inner_text('#setupChecks')
        assert 'WAN' in page.locator('#setupCabling tr').nth(1).inner_text()
        assert 'LAN' in page.locator('#setupCabling tr').nth(2).inner_text()
        page.click('#setupNext');page.click('#setupConfigure');assert page.inner_text('#heading')=='DHCP & DNS'
        go(page,'devices')
        assert page.locator('#deviceRows tr').count()==2
        page.select_option('#deviceSource','neighbor')
        assert page.locator('#deviceRows tr').count()==1
        page.fill('#deviceSearch','notfound')
        assert page.is_visible('#deviceEmpty')
        go(page,'diagnostics')
        assert page.locator('#packetRows tr').count()==2
        assert 'drop' in page.locator('#packetRows tr').nth(0).inner_text()
        page.select_option('#trafficOrder','oldest')
        assert '172.20.10.2:50001' in page.locator('#packetRows tr').nth(0).inner_text()
        assert '192.0.2.1:443' in page.locator('#packetRows tr').nth(0).inner_text()
        page.select_option('#trafficAction','drop')
        assert page.locator('#packetRows tr').count()==1
        assert 'UDP' in page.locator('#packetRows tr').nth(0).inner_text()
        page.locator('summary',has_text='Raw matching log entries').click()
        assert '<b>literal</b>' in page.inner_text('#traffic')
        assert not page.locator('#traffic b').count()
        page.fill('#trafficSearch','172.20.10.2')
        assert page.inner_text('#traffic')=='No matching logged packets'
        assert page.evaluate('ops')==['state']
        page.evaluate("fixture.role='viewer';render(fixture)")
        go(page,'setup')
        assert page.locator('#setupConfigure').is_disabled()
        assert not page.is_visible('#onboard')
        for tab in ('setup','devices','diagnostics'):
            go(page,tab)
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),tab
        assert not errors,errors
        browser.close()



def test_security_controls_and_wan_recovery():
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':1024,'height':800})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""()=>{
          window.fixture={revision:1,uptime:50,mgmt:'eth0',address:'10.0.2.15/24',managementScope:'private',
            managementSources:['10.0.2.0/24'],nics:['eth0','eth1','eth2'].map(name=>({name,mac:'52:54:00:00:00:0'+name.slice(-1),state:'up'})),
            role:'admin',config:{wan:'eth1',lan:'eth2',wanIP:'192.0.2.2/24',gateway:'192.0.2.1',lanIP:'172.20.10.1/24',
              rules:[],forwards:[],advanced:{ipBlock:{mode:'log',ingress:['198.51.100.0/24'],egress:[]}}},
            edge:{traffic:[],reputationEvents:['p0rep-ingress-log <b>literal</b>'],vpnEngines:{wireguard:{engine:true,configured:true,running:true},ipsec:{engine:true,configured:false},openvpn:{engine:false,configured:false}},
                vpnPeers:[{publicKey:'abcdefghijklm',lastHandshake:0,rx:1024,tx:2048}]},
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},events:[],mem:[]};
          window.fetch=async()=>({ok:true,json:async()=>fixture})
        }""")
        page.set_content(Path(__file__).with_name('dashboard.html').read_text())
        page.evaluate('clearInterval(timer)')
        go(page,'security')
        assert page.input_value('#ipBlockMode')=='log'
        assert page.input_value('#ipBlockIngress')=='198.51.100.0/24'
        page.select_option('#ipBlockMode','block');page.fill('#ipBlockEgress','203.0.113.1/32\n203.0.113.2/32')
        assert page.evaluate('read().advanced.ipBlock')=={'mode':'block','ingress':['198.51.100.0/24'],'egress':['203.0.113.1/32','203.0.113.2/32']}
        assert '<b>literal</b>' in page.locator('#repEvents').text_content() and not page.locator('#repEvents b').count()
        go(page,'zones');assert 'Running' in page.inner_text('#vpnEngines')
        assert 'Engine installed' in page.inner_text('#vpnEngines') and 'Not installed' in page.inner_text('#vpnEngines')
        assert 'No handshake recorded' in page.inner_text('#vpnPeerActivity')
        page.click('#startWireGuard')
        assert page.is_visible('#guide')
        page.click('#guideCancel')
        page.evaluate("""fixture.config.advanced.vpn={listen:51820,address:'10.4.0.1/24',peers:[{public:'abcdefghijklm',address:'10.4.0.2'}]};fixture.edge.vpn='A'.repeat(43)+'=';render(fixture)""")
        assert '10.4.0.2' in page.inner_text('#peerActivity')
        page.fill('#clientEndpoint','vpn.example.org')
        page.fill('#clientRoutes','172.20.10.0/24')
        page.click('#peerActivity button')
        assert 'Endpoint = vpn.example.org:51820' in page.inner_text('#clientText')
        assert 'PrivateKey =' not in page.inner_text('#clientText')
        page.fill('#clientEndpoint','invalid:443')
        page.click('#peerActivity button')
        assert not page.is_visible('#saveClient')
        page.evaluate("fixture.managementScope='wan-recovery';render(fixture)")
        go(page,'network');assert page.is_disabled('#preview')
        go(page,'access')
        assert 'Temporary / source restricted' in page.inner_text('#accessInfo')
        assert 'Temporary WAN recovery' in page.inner_text('#managementFooter')
        assert not errors,errors
        browser.close()

def test_offline_wizards():
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':390,'height':844})
        page.set_default_timeout(3000)
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""()=>{window.ops=[];window.fixture={revision:1,uptime:10,role:'admin',managementScope:'private',mgmt:'eth0',address:'192.168.22.37/24',
            nics:['eth0','eth1'].map(name=>({name,mac:'52:54:00:00:00:0'+name.slice(-1),state:'up'})),
            inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},events:[],edge:{traffic:[]},mem:[]};
            window.fetch=async(url,r)=>{ops.push(JSON.parse(r.body).op);return {ok:true,json:async()=>fixture}}}""")
        page.set_content(Path(__file__).with_name('dashboard.html').read_text())
        page.evaluate('clearInterval(timer)')
        page.evaluate('''()=>{Object.assign(fixture.nics[0],{rx_bytes:0,tx_bytes:0});
          fixture.accounts=[{name:"admin",role:"admin",enabled:true,mfa:false}];render(fixture);
          fixture.uptime+=4;fixture.nics[0].rx_bytes=500000;paint(fixture)}''')
        assert page.is_visible('#factorJump')
        page.evaluate("fixture.accounts[0].mfa=true;render(fixture)")
        assert not page.is_visible('#factorJump')
        assert '1.00 Mbps' in page.inner_text('#healthGrid')
        assert 'Default route' not in page.inner_text('#healthGrid')
        page.evaluate('fixture.nics[0].rx_bytes=1;paint(fixture)')
        assert 'Waiting for second sample' in page.inner_text('#healthGrid')
        page.click('#settingsSearch')
        page.fill('#settingsQuery','threat intel')
        assert 'Inspection' in page.inner_text('#settingsResults')
        assert 'Threat intelligence' in page.inner_text('#settingsResults')
        page.keyboard.press('Escape')
        page.click('#openHelp')
        assert page.evaluate("Object.keys(tabs).every(k=>manual[k])")
        page.fill('#helpSearch','single-NIC')
        assert 'console 9' in page.inner_text('#helpResults')
        page.click('#closeHelp');go(page,'setup')
        page.evaluate("fixture.managementScope='wan-recovery';render(fixture)")
        page.click('#wizard-network');assert not page.is_visible('#guide')
        assert 'private administrator' in page.inner_text('#notice')
        page.evaluate("fixture.managementScope='private';render(fixture)")
        page.click('#wizard-network');page.click('#guideNext')
        assert 'different adapters' in page.inner_text('#guideError')
        page.select_option('#guided-wan','eth1');page.click('#guideNext')
        assert page.is_checked('#guided-wanAuto') and not page.is_visible('#guided-gateway')
        page.uncheck('#guided-wanAuto');page.click('#guideNext')
        assert 'gateway' in page.inner_text('#guideError')
        page.click('#guideCancel');assert not page.is_checked('#enabled')
        page.click('#wizard-network');page.select_option('#guided-wan','eth1')
        for _ in range(4):page.click('#guideNext')
        assert page.evaluate("read().advanced.dhcpWAN && read().lanIP===fixture.address")
        go(page,'setup');page.click('#wizard-services')
        page.check('#guided-dnsOn');page.fill('#guided-servers','192.0.2.53');page.click('#guideNext')
        page.check('#guided-dhcpOn');page.fill('#guided-firstIP','192.168.22.50');page.fill('#guided-lastIP','192.168.22.99')
        page.click('#guideNext');page.click('#guideNext')
        assert page.evaluate('read().dhcp.start')=='192.168.22.50'
        go(page,'setup');page.click('#wizard-reputation')
        page.select_option('#guided-ipBlockMode','log');page.click('#guideNext')
        page.fill('#guided-ipBlockIngress','198.51.100.12/32');page.click('#guideNext');page.click('#guideNext')
        assert page.evaluate('read().advanced.ipBlock.mode')=='log'
        for name,fields in [('wireguard',[{'wgIP':'172.18.3.1/24'},{'peerIP':'172.18.3.2','peerKey':'B'*43+'='}]),
                            ('openvpn',[{'ovHost':'192.0.2.10'},{'ovIP':'172.18.1.1/30','ovPin':':'.join(['AC']*32)}]),
                            ('ipsec',[{'ikeHost':'192.0.2.11'},{'ikeIP':'172.18.2.1/30'}])]:
            go(page,'setup');page.click('#wizard-'+name)
            page.click('#guideNext');assert page.inner_text('#guideError')
            for inputs in fields:
                for key,val in inputs.items():page.fill('#guided-'+key,val)
                page.click('#guideNext');assert not page.inner_text('#guideError')
            page.click('#guideNext')
        draft=page.evaluate('read().advanced')
        assert draft['vpn']['peers'][0]['address']=='172.18.3.2'
        assert draft['openvpn']['role']=='client' and draft['ipsec']['address']=='172.18.2.1/30'
        go(page,'network');page.locator('#wan').locator('xpath=../..').locator('button').click()
        assert page.is_visible('#'+page.get_attribute('#wan','aria-describedby'))
        page.evaluate("fixture.nics.pop();render(fixture)")
        go(page,'setup');page.click('#wizard-network');assert page.is_visible('#helpDesk')
        assert page.evaluate('ops')==['state']
        assert not errors,errors
        browser.close()


def test_operator_workspace():
    """Keyboard search, widget ordering and persistence, and safe view-only UI."""
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
        page=browser.new_page(viewport={'width':1440,'height':900})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.add_init_script("""window.ops=[];
          window.fetch=async(url,req)=>{ops.push(JSON.parse(req.body).op);return {ok:true,json:async()=>({
            revision:1,uptime:60,mgmt:'eth0',address:'10.0.2.15/24',role:'admin',forward:false,
            nics:[{name:'eth0',mac:'52:54:00:00:00:01',state:'up'},{name:'eth1',mac:'52:54:00:00:00:02',state:'up'}],
            edge:{traffic:[]},inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},
            events:[],mem:[]})}}""")
        page.goto(Path(__file__).with_name('dashboard.html').resolve().as_uri())
        page.wait_for_selector('#onboard')
        page.evaluate('clearInterval(timer)')
        page.keyboard.press('Control+k')
        assert page.is_visible('#settingsFinder')
        page.fill('#settingsQuery','openvpn')
        assert 'VPN' in page.inner_text('#settingsResults')
        page.locator('#settingsResults button',has_text='VPN').first.click()
        assert page.inner_text('#heading')=='VPN'
        assert page.inner_text('#breadcrumb')=='Network'
        page.click('#settingsSearch')
        page.fill('#settingsQuery','not_a_real_setting')
        assert 'No matching' in page.inner_text('#settingsResults')
        page.keyboard.press('Escape')
        page.locator('#settingsFinder').wait_for(state='hidden')
        go(page,'overview')
        assert page.inner_text('#heading')=='Dashboard'
        assert 'Routing is not configured' in page.inner_text('#attentionList')
        page.click('#favoritePage')
        assert page.get_attribute('#favoritePage','aria-pressed')=='true'
        assert 'Dashboard' in page.inner_text('#navShortcuts')
        page.locator('#overviewViews button[data-view=security]').click()
        assert not page.is_visible('[data-widget=traffic]')
        assert page.is_visible('#networkOverview') and page.is_visible('#attention')
        page.locator('#overviewViews button[data-view=all]').click()
        assert page.is_visible('[data-widget=traffic]')
        go(page,'network');pane(page,'VLANs')
        assert page.is_visible('#newVlan') and not page.is_visible('#wan')
        page.go_back();assert page.is_visible('#wan')
        go(page,'overview')
        page.click('#customizeDashboard')
        page.get_by_role('checkbox',name='WAN traffic graphs',exact=True).uncheck()
        page.get_by_role('button',name='Move up Interface inventory',exact=True).click()
        assert page.evaluate("Array.from(document.querySelectorAll('#dashboardWidgets>div')).map(n=>n.dataset.widget)")==['metrics','interfaces','traffic','activity']
        page.click('#closeWidgets')
        assert not page.is_visible('[data-widget=traffic]')
        assert page.is_visible('#onboard') and page.is_visible('#networkOverview')
        page.click('#theme')
        assert page.evaluate("document.documentElement.classList.contains('light')")
        assert page.evaluate("ops")==['state']
        page.reload()
        page.wait_for_selector('#onboard')
        page.evaluate('clearInterval(timer)')
        assert page.evaluate("document.documentElement.classList.contains('light')")
        assert not page.is_visible('[data-widget=traffic]')
        assert page.get_attribute('#favoritePage','aria-pressed')=='true'
        page.click('#customizeDashboard')
        page.click('#resetWidgets')
        page.click('#closeWidgets')
        assert page.is_visible('[data-widget=traffic]')
        assert page.evaluate("Array.from(document.querySelectorAll('#dashboardWidgets>div')).map(n=>n.dataset.widget)")==['metrics','traffic','interfaces','activity']
        page.click('#customizeDashboard')
        page.fill('#layoutName','NOC shift')
        page.click('#copyLayout')
        page.get_by_role('checkbox',name='Traffic map',exact=True).check()
        page.click('#closeWidgets')
        page.click('#siteSetup')
        page.fill('#siteText','10.0.0.1/24, Invalid, 0, 0')
        page.click('#saveSites')
        assert 'Check row' in page.inner_text('#siteError')
        page.fill('#siteText','10.0.0.0/24, East, 30, -81\n10.1.0.0/24, West, 34, -118')
        page.click('#saveSites')
        page.reload()
        page.wait_for_selector('#geoPlot')
        page.evaluate('clearInterval(timer)')
        assert page.input_value('#layoutPick')=='0'
        for width in (390,1440):
            page.set_viewport_size({'width':width,'height':900})
            bounds=page.locator('#geoPlot').bounding_box()
            assert bounds['height']>100 and abs(bounds['width']-2*bounds['height'])<3,bounds
        page.evaluate("""state.edge.traffic=['pr0tect-1-accept IN=a OUT=b SRC=10.0.0.1 DST=10.1.0.2 PROTO=TCP','pr0tect-2-drop IN=b OUT=a SRC=10.1.0.2 DST=10.8.0.2 PROTO=UDP'];paintTraffic(state)""")
        assert page.locator('#geoLines path').count()==1
        assert '1 unmatched' in page.inner_text('#mapSummary')
        page.select_option('#mapFilter','drop')
        assert page.locator('#geoLines path').count()==0
        page.select_option('#layoutPick','-1')
        assert not page.is_visible('#geoPlot')
        go(page,'setup')
        page.locator('#setupStepList button').nth(2).click()
        assert page.inner_text('#setupProgress')=='Step 3 of 4'
        assert page.locator('#setupStepList button').nth(2).get_attribute('aria-current')=='step'
        for width in (360,768,1024,1440):
            page.set_viewport_size({'width':width,'height':900})
            page.click('#settingsSearch');page.fill('#settingsQuery','dhcp')
            assert page.locator('#settingsResults button').count()>0
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
            page.keyboard.press('Escape')
            go(page,'overview')
            page.click('#customizeDashboard')
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
            page.click('#closeWidgets')
        assert page.evaluate('ops')==['state']
        assert not errors,errors
        browser.close()

if __name__=='__main__':
    test_refresh()
    test_overview()
    test_management()
    test_rc1_operator_guidance()
    test_security_controls_and_wan_recovery()
    test_offline_wizards()
    test_operator_workspace()
    print('Seven dashboard suites passed')

