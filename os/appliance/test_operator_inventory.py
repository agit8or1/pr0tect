"""Source-only operator inventory; no appliance traffic, credentials or writes."""
import argparse
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


def inventory():
    markup = (ROOT / 'dashboard.html').read_text().replace(
        '/* MIGRATION */', (ROOT / 'migration.js').read_text())
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
        try:
            page = browser.new_page(viewport={'width': 1366, 'height': 768})
            page.route('**/*', lambda route: route.fulfill(
                content_type='text/html', body=markup)
                if route.request.resource_type == 'document'
                else route.abort())
            page.goto('https://inventory.invalid/')
            page.wait_for_function("typeof tabs === 'object' && !!document.getElementById('gooverview')")
            report = page.evaluate("""() => {
              const ids = [...document.querySelectorAll('[id]')].map(n => n.id);
              const pages = Object.entries(tabs).map(([key, title]) => {
                const section = document.getElementById(key);
                if (!section) throw Error('Missing page: ' + key);
                const group = Object.entries(groups).filter(([, items]) => items.includes(key)).map(([name]) => name);
                const panes = Object.keys(views[key] || {});
                const actual = [...new Set([...section.querySelectorAll(':scope > [data-pane]')].map(n => n.dataset.pane))];
                const controls = [...section.querySelectorAll('input,select,textarea,button')].map(n => ({
                  tag: n.tagName.toLowerCase(), id: n.id || null,
                  pane: n.closest('[data-pane]')?.dataset.pane || null,
                  label: n.getAttribute('aria-label') || [...(n.labels || [])].map(x => x.textContent.trim()).join(' ') ||
                    (n.tagName === 'BUTTON' ? n.textContent.trim() : null) || null,
                  labelledBy: n.getAttribute('aria-labelledby') || null
                }));
                return {key, title, group, panes, actualPanes: actual,
                  navigation: !!document.getElementById('go'+key), controls};
              });
              return {pages, groups, duplicateIds: ids.filter((id, i) => ids.indexOf(id) !== i)};
            }""")
            keys = [row['key'] for row in report['pages']]
            grouped = [key for group in report['groups'].values() for key in group]
            assert len(grouped) == len(set(grouped)) and set(keys) == set(grouped), grouped
            assert not report['duplicateIds'], report['duplicateIds']
            for row in report['pages']:
                assert row['navigation'] and len(row['group']) == 1, row['key']
                assert set(row['panes']) == set(row['actualPanes']), row
            report['scope'] = 'Offline rendered static controls only; dynamic rows, permissions, RPCs and installed acceptance require separate evidence.'
            report['unlabelledControls'] = sum(
                1 for row in report['pages'] for c in row['controls']
                if not c['label'] and not c['labelledBy'])
            return report
        finally:
            browser.close()


def vpn_wizard_regression():
    """Exercise actual wizard controls on an offline synthetic admin draft."""
    markup = (ROOT / 'dashboard.html').read_text().replace(
        '/* MIGRATION */', (ROOT / 'migration.js').read_text())
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
        try:
            page = browser.new_page(viewport={'width': 390, 'height': 844})
            page.route('**/*', lambda route: route.fulfill(
                content_type='text/html', body=markup)
                if route.request.resource_type == 'document'
                else route.abort())
            page.goto('https://wizard.invalid/')
            page.wait_for_function('typeof busy !== "undefined" && !busy')
            page.evaluate("""() => {
              clearInterval(timer);
              state={role:'admin',managementScope:'private',revision:7,
                nics:[],mgmt:'eth0',config:{},remaining:0,systemTrial:null};
              revision=7;
              $('enabled').checked=true;
              show('zones','status');
            }""")
            launch = page.locator('#startWireGuard')
            dialog = page.locator('#guide')
            for change in ["state.role='viewer'",
                           "state.role='admin';state.managementScope='wan-recovery'",
                           "state.managementScope='private';state.systemTrial={remaining:60}",
                           "state.systemTrial=null;state.remaining=60"]:
                page.evaluate(change)
                launch.click()
                assert not dialog.is_visible(), change
            page.evaluate("""() => {
              state.remaining=0;
              line('peers',{public:'A'.repeat(43)+'=',address:'172.21.0.2'});
            }""")
            launch.click()
            assert dialog.is_visible()
            page.locator('#guided-wgIP').fill('172.22.0.1/24')
            page.locator('#guided-wgPort').fill('51820')
            page.locator('#guideNext').click()
            assert 'invalidate an existing peer' in page.locator('#guideError').inner_text()
            page.locator('#guided-wgIP').fill('172.21.0.1/24')
            # Collision checks use the current draft, including uncommitted VLANs.
            for field, label in [('lanIP', 'LAN'), ('wanIP', 'WAN')]:
                previous = page.locator('#'+field).input_value()
                page.evaluate("([field,value])=>$(field).value=value", [field, '172.21.0.254/24'])
                page.locator('#guideNext').click()
                assert 'overlaps '+label in page.locator('#guideError').inner_text()
                page.evaluate("([field,value])=>$(field).value=value", [field, previous])
            page.evaluate("state.address='172.21.0.254/24'")
            page.locator('#guideNext').click()
            assert 'overlaps active management' in page.locator('#guideError').inner_text()
            page.evaluate("delete state.address;line('vlans',{name:'Guest',tag:20,address:'172.21.0.254/24'})")
            page.locator('#guideNext').click()
            assert 'overlaps VLAN' in page.locator('#guideError').inner_text()
            page.evaluate("$('vlans').replaceChildren();line('backups',{address:'172.21.0.254/24'})")
            page.locator('#guideNext').click()
            assert 'overlaps backup WAN' in page.locator('#guideError').inner_text()
            page.evaluate("$('backups').replaceChildren();$('ovOn').checked=true;$('ovIP').value='172.21.0.5/30'")
            page.locator('#guideNext').click()
            assert 'overlaps OpenVPN' in page.locator('#guideError').inner_text()
            page.evaluate("$('ovOn').checked=false")
            for port in ['53', '67', '68', '8443']:
                page.locator('#guided-wgPort').fill(port)
                page.locator('#guideNext').click()
                assert 'reserved or used' in page.locator('#guideError').inner_text(), port
            page.evaluate("line('forwards',{external:'51820'})")
            page.locator('#guided-wgPort').fill('51820')
            page.locator('#guideNext').click()
            assert 'reserved or used' in page.locator('#guideError').inner_text()
            page.evaluate("$('forwards').replaceChildren();$('ovOn').checked=true")
            page.locator('#guided-wgPort').fill('1194')
            page.locator('#guideNext').click()
            assert 'reserved or used' in page.locator('#guideError').inner_text()
            page.evaluate("$('ovOn').checked=false;$('ikeOn').checked=true")
            page.locator('#guided-wgPort').fill('4500')
            page.locator('#guideNext').click()
            assert 'reserved or used' in page.locator('#guideError').inner_text()
            page.evaluate("$('ikeOn').checked=false")
            page.locator('#guided-wgPort').fill('51820')
            page.locator('#guideNext').click()
            page.locator('#guided-peerKey').fill('A'*43+'=')
            page.locator('#guided-peerIP').fill('172.21.0.3')
            page.locator('#guideNext').click()
            assert 'public key is already' in page.locator('#guideError').inner_text()
            page.locator('#guided-peerKey').fill('B'*43+'=')
            page.locator('#guided-peerIP').fill('172.21.0.2')
            page.locator('#guideNext').click()
            assert 'address is already assigned' in page.locator('#guideError').inner_text()
            assert page.locator('#peers > .rule').count() == 1
            page.locator('#guided-peerIP').fill('172.21.0.3')
            page.locator('#guideNext').click()
            assert page.locator('#guideTitle').inner_text() == 'Review draft'
            page.evaluate('state.systemTrial={remaining:60}')
            page.locator('#guideNext').click()
            assert 'configuration changed' in page.locator('#guideError').inner_text()
            assert page.locator('#peers > .rule').count() == 1
            page.locator('#guideCancel').click()
            assert not dialog.is_visible()
            assert page.locator('#peers > .rule').count() == 1
            print('PASS offline mobile WireGuard wizard: role/trial gates, duplicate public key/address and cancellation')

            # Fixed-peer wizards must reject malformed endpoints, non-private or
            # unusable /30s, and endpoint/tunnel overlap before copying a draft.
            page.evaluate("state.systemTrial=null;$('wanIP').value='192.0.2.10/24';show('zones','status')")
            for name, host, address, enabled in [
                    ('OpenVPN', 'ovHost', 'ovIP', 'ovOn'),
                    ('IPsec', 'ikeHost', 'ikeIP', 'ikeOn')]:
                page.evaluate(f"$('{enabled}').checked=false")
                launch_fixed = page.locator('#start'+name)
                launch_fixed.click()
                assert dialog.is_visible()
                remote = page.locator('#guided-'+host)
                remote.fill('198.51.100.8')
                for table in ['backups', 'paths']:
                    page.evaluate(f"line('{table}')")
                    page.locator('#guideNext').click()
                    assert 'single WAN without policy routes' in page.locator('#guideError').inner_text()
                    page.evaluate(f"$('{table}').replaceChildren()")
                port = '1194' if name == 'OpenVPN' else '500'
                page.evaluate(f"line('forwards',{{external:'{port}'}})")
                page.locator('#guideNext').click()
                assert 'required UDP port' in page.locator('#guideError').inner_text()
                page.evaluate("$('forwards').replaceChildren();$('wgEnabled').checked=true")
                page.evaluate(f"$('wgPort').value='{port}'")
                page.locator('#guideNext').click()
                assert 'required UDP port' in page.locator('#guideError').inner_text()
                page.evaluate("$('wgEnabled').checked=false")
                for invalid in ['0.0.0.0', '127.0.0.1', '169.254.1.1',
                                '224.0.0.1', '255.255.255.255', '192.0.2.10']:
                    remote.fill(invalid)
                    page.locator('#guideNext').click()
                    assert 'distinct remote unicast' in page.locator('#guideError').inner_text(), invalid
                remote.fill('172.18.1.2')
                page.locator('#guideNext').click()
                local = page.locator('#guided-'+address)
                for invalid in ['8.8.8.1/30', '172.18.1.0/30', '172.18.1.1/24']:
                    local.fill(invalid)
                    page.locator('#guideNext').click()
                    assert 'private tunnel host with /30' in page.locator('#guideError').inner_text(), invalid
                local.fill('172.18.1.1/30')
                page.locator('#guideNext').click()
                assert 'outside the tunnel subnet' in page.locator('#guideError').inner_text()
                page.locator('#guidePrev').click()
                remote.fill('198.51.100.8')
                page.locator('#guideNext').click()
                local.fill('172.18.1.1/30')
                previous = page.locator('#lanIP').input_value()
                page.evaluate("$('lanIP').value='172.18.1.254/24'")
                page.locator('#guideNext').click()
                assert 'overlaps LAN' in page.locator('#guideError').inner_text()
                page.evaluate("value=>$('lanIP').value=value", previous)
                page.evaluate("$('wgEnabled').checked=true;$('wgIP').value='172.18.1.254/24';$('wgPort').value='51820'")
                page.locator('#guideNext').click()
                assert 'overlaps WireGuard' in page.locator('#guideError').inner_text()
                page.evaluate("$('wgEnabled').checked=false")
                if name == 'OpenVPN':
                    pin = page.locator('#guided-ovPin')
                    pin.fill('invalid')
                    page.locator('#guideNext').click()
                    assert 'certificate fingerprint' in page.locator('#guideError').inner_text()
                    pin.fill(':'.join(['AB']*32))
                page.locator('#guideNext').click()
                assert page.locator('#guideTitle').inner_text() == 'Review draft'
                assert not page.locator('#'+enabled).is_checked()
                page.locator('#guideCancel').click()
                assert not dialog.is_visible()
                assert not page.locator('#'+enabled).is_checked()
            print('PASS offline mobile VPN wizards: reserved and conflicting ports, existing peers, single-WAN constraints, endpoint, private /30, draft network/tunnel overlap, fingerprint and cancellation checks')

            # Client profile generation is read-only; it must never invalidate a reviewed config.
            page.evaluate("""() => {
              state.systemTrial=null;
              state.config={advanced:{vpn:{listen:51820,peers:[{public:'A'.repeat(43)+'=',address:'172.21.0.2'}]}}};
              state.edge={vpn:'C'.repeat(43)+'=',vpnPeers:[]};
              dirty=false;draft={marker:true};
              renderVpnPeers(state);
              show('zones','status');
            }""")
            profile = page.locator('#peerActivity button')
            save = page.locator('#saveClient')
            page.locator('#clientEndpoint').fill('vpn.example.invalid')
            page.locator('#clientRoutes').fill('192.168.10.1/24')
            assert page.evaluate('!dirty && draft.marker === true')
            profile.click()
            assert 'split tunnel network' in page.locator('#clientStatus').inner_text()
            assert not save.is_visible()
            page.locator('#clientRoutes').fill('192.168.10.0/24')
            profile.click()
            assert save.is_visible()
            expected = page.locator('#clientText').inner_text()
            assert 'Address = 172.21.0.2/32' in expected
            assert 'Endpoint = vpn.example.invalid:51820' in expected
            assert 'AllowedIPs = 192.168.10.0/24' in expected
            assert 'PrivateKey =' not in expected
            with page.expect_download() as event:
                save.click()
            assert event.value.suggested_filename == 'wireguard-client-settings.txt'
            assert Path(event.value.path()).read_text() == expected
            assert page.evaluate('!dirty && draft.marker === true')
            # A trial or changed role between generation and export must invalidate the output.
            page.evaluate('state.systemTrial={remaining:60}')
            save.click()
            assert not save.is_visible()
            assert not page.locator('#clientText').inner_text()
            page.evaluate('state.systemTrial=null;renderVpnPeers(state)')
            profile.click()
            assert save.is_visible()
            page.evaluate("state.role='viewer'")
            save.click()
            assert not save.is_visible()
            assert not page.locator('#clientText').inner_text()
            page.evaluate("state.role='admin';renderVpnPeers(state)")
            profile.click()
            assert save.is_visible()
            # Offline state fetch fails: previously generated material is invalidated.
            page.evaluate('refresh()')
            assert not save.is_visible()
            assert profile.is_disabled()
            assert not page.locator('#clientText').inner_text()
            assert page.evaluate('!dirty && draft.marker === true')
            print('PASS offline mobile WireGuard client profile: validated download, draft isolation and stale authorization/refresh rejection')

        finally:
            browser.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    data = inventory()
    args.output.write_text(json.dumps(data, indent=2) + '\n')
    print('PASS navigation inventory:', len(data['pages']), 'pages,',
          sum(len(row['panes']) for row in data['pages']), 'named panes; no duplicate IDs')
    print('Controls needing label review:', data['unlabelledControls'])
    missing = [(row['key'], c['tag'], c['id']) for row in data['pages']
               for c in row['controls'] if not c['label'] and not c['labelledBy']]
    assert not missing, f'Static controls missing accessible label metadata: {missing}'

    vpn_wizard_regression()
