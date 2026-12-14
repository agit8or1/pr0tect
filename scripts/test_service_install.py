"""Opt-in systemd integration on a one-use GitHub Linux runner, never on a developer machine."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import time
import unittest

from test_00_native import selected


@unittest.skipUnless(os.getenv('GITHUB_ACTIONS') == 'true' and os.getenv('RUNNER_ENVIRONMENT') == 'github-hosted'
                     and os.getenv('GITHUB_REPOSITORY') == 'agit8or1/pr0tect'
                     and os.getenv('GITHUB_REF') == 'refs/heads/codex/p1-service-inventory'
                     and os.getenv('GITHUB_EVENT_NAME') == 'push' and selected('systemd'),
                     'Disposable hosted service check only')
class ServiceInstall(unittest.TestCase):
    def test_install_and_restart(self):
        def output(*args):
            return subprocess.check_output(args, text=True, timeout=30).strip()
        net = json.loads(output('ip','-j','-4','address','show'))
        ip = next(item['local'] for link in net for item in link['addr_info']
                  if item['scope']=='global' and ipaddress.ip_address(item['local']).is_private)
        subprocess.run(['sudo','-n','bash','scripts/install-service.sh',ip], check=True, timeout=240, capture_output=True)
        self.addCleanup(subprocess.run, ['sudo','-n','systemctl','disable','--now','pr0tect'],check=True)
        self.assertEqual(output('systemctl','is-enabled','pr0tect'),'enabled')
        self.assertEqual(output('systemctl','show','-p','User','--value','pr0tect'),'pr0tect')
        before = output('systemctl','show','-p','MainPID','--value','pr0tect')
        subprocess.run(['sudo','-n','bash','scripts/install-service.sh','--repair'],
                       check=True, timeout=180, capture_output=True)
        for _ in range(60):
            status = subprocess.run(['sudo','-n','curl','-qs','--max-time','3','--noproxy','*',
                '--cacert','/etc/pr0tect/dashboard.crt','-o','/dev/null','-w','%{http_code}',
                f'https://{ip}:8787/api/state'], text=True, capture_output=True, timeout=5)
            if status.stdout == '401':
                break
            time.sleep(1)
        self.assertEqual(status.stdout, '401')
        page = output('sudo','-n','curl','-qfs','--noproxy','*','--cacert',
                      '/etc/pr0tect/dashboard.crt',f'https://{ip}:8787/setup')
        self.assertIn('Set up pr0tect',page)
        self.assertNotIn('name="code"',page)
        self.assertNotEqual(before,output('systemctl','show','-p','MainPID','--value','pr0tect'))
        print('systemd enabled, private login page verified, restart and API authentication passed')
