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
            page.locator('#guided-wgIP').fill('172.21.0.1/24')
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
