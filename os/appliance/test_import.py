"""Offline tests for the browser-local migration assistant. No original XML crosses the API."""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright
import router

NICS={'eth0':'52:54:00:12:34:56','eth1':'52:54:00:00:00:11','eth2':'52:54:00:00:00:12','eth3':'52:54:00:00:00:13'}


def fixture(vendor):
    alias='<alias><name>Office</name><type>network</type><address>172.20.10.0/24</address></alias>'
    aliases='<aliases>'+alias+'</aliases>'
    if vendor=='opnsense':
        aliases='<OPNsense><Firewall><Alias>'+aliases.replace('address','content')+'</Alias></Firewall></OPNsense>'
    xml=f'''<{vendor}>
    <system><dnsserver>192.168.44.1</dnsserver><user><password>SENSITIVE_FIXTURE</password></user></system>
    <interfaces><wan><if>igb0</if><ipaddr>192.168.44.2</ipaddr><subnet>24</subnet><gateway>upstream</gateway></wan>
    <lan><if>igb1</if><ipaddr>172.20.10.1</ipaddr><subnet>24</subnet></lan>
    <opt1><if>igb1.40</if><ipaddr>172.20.40.1</ipaddr><subnet>24</subnet></opt1></interfaces>
    <vlans><vlan><if>igb1</if><tag>40</tag><vlanif>igb1.40</vlanif></vlan></vlans>
    <gateways><gateway_item><name>upstream</name><gateway>192.168.44.1</gateway><interface>wan</interface></gateway_item></gateways>
    {aliases}
    <dhcpd><lan><enable/><range><from>172.20.10.50</from><to>172.20.10.90</to></range>
    <staticmap><mac>52:54:00:01:00:12</mac><ipaddr>172.20.10.2</ipaddr></staticmap></lan></dhcpd>
    <filter><rule><type>block</type><interface>lan</interface><protocol>tcp</protocol><source><network>lan</network></source>
    <destination><any/><port>8888</port></destination><log/></rule>
    <rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol><source><address>Office</address></source>
    <destination><any/><port>443</port></destination></rule></filter>
    <nat><outbound><mode>automatic</mode></outbound><rule><interface>wan</interface><protocol>tcp</protocol>
    <destination><network>wanip</network><port>8080</port></destination><target>172.20.10.2</target><local-port>80</local-port>
    </rule></nat></{vendor}>'''
    if vendor=="opnsense":
        xml=xml.replace("</interfaces>","<opt2><if>igb2</if><ipaddr>10.44.0.15</ipaddr><subnet>24</subnet><gateway>backup</gateway></opt2></interfaces>")
        xml=xml.replace("</gateways>","<gateway_item><name>backup</name><gateway>10.44.0.2</gateway><interface>opt2</interface></gateway_item></gateways><staticroutes><route><network>10.99.0.0/24</network><gateway>backup</gateway></route></staticroutes>")
    return xml


def migrate(page,vendor):
    page.select_option('#jumpTo', 'migrate')
    page.locator('#migrationFile').set_input_files(dict(name='config.xml',mimeType='application/xml',buffer=fixture(vendor).encode()))
    page.wait_for_selector('#migrationSetup',timeout=10000)
    assert 'SENSITIVE_FIXTURE' not in page.locator('#migrationReport').inner_text()
    assert not page.is_checked('#migrationNAT')
    page.select_option('#mapwan','eth1')
    page.select_option('#maplan','eth2')
    if vendor=='opnsense':
        page.select_option('#mapExtras select','eth3')
        page.check('#migrationRoutes')
    for item in ['migrationRules','migrationNAT','migrationDHCP','migrationAck']:
        page.check('#'+item)
    page.click('#migrationLoad')
    page.locator('#network').wait_for(state='visible',timeout=90000)
    assert page.locator('#network').is_visible(),page.locator('#notice').inner_text()
    config=page.evaluate('read()')
    assert [r['action'] for r in config['rules']]==['drop','accept']
    assert config['rules'][1]['source']=='@Office' and config['advanced']['vlans'][0]['tag']==40
    assert config['forwards'][0]['external']==8080 and config['dhcp']['minutes']==120
    router.validate(config,NICS)
    if vendor=="opnsense":
        assert config["static"]==[dict(nic="eth3",dest="10.99.0.0/24",via="10.44.0.2")]
    page.click('#discard')
    print(vendor,'draft validated and discarded')


def test_import():
    with sync_playwright() as driver:
        browser=driver.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'),args=['--disable-dev-shm-usage'])
        page=browser.new_page(viewport={'width':390,'height':844})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.evaluate("""nics=>{
        window.sent=[];
        window.fetch=async(url,request)=>{
          sent.push(request.body);
          return {ok:true,json:async()=>({revision:1,role:'admin',nics,mgmt:'eth0',address:'10.0.2.15/24',
            edge:{traffic:[]},inspection:{state:'Disabled'},services:{state:'Disabled',leases:[]},events:[],mem:[],uptime:10})}
        }}""",[dict(name=k,mac=v,rx_bytes=0,tx_bytes=0) for k,v in NICS.items()])
        page.set_content(Path('dashboard.html').read_text().replace('/* MIGRATION */',Path('migration.js').read_text()))
        page.evaluate('clearInterval(timer)')
        for vendor in ('pfsense','opnsense'):
            migrate(page,vendor)
        assert not errors,errors
        requests=page.evaluate('sent')
        assert 'SENSITIVE_FIXTURE' not in str(requests)
        assert [json.loads(x)['op'] for x in requests]==['state','preview','preview']
        xml=fixture('pfsense')
        for bad in ['<!DOCTYPE x>'+xml,xml[:-5],'<other/>',xml.replace('<wan>','<wan/><wan>')]:
            assert page.evaluate('x=>{try{translateBackup(x);return false}catch{return true}}',bad)
        for field in ['<floating/>','<sched>work</sched>','<gateway>Failover</gateway>']:
            result=page.evaluate('x=>translateBackup(x)',xml.replace('<type>block',field+'<type>block'))
            assert not result['config']['rules'] and result['warnings']
        browser.close()


if __name__=='__main__':
    test_import()
