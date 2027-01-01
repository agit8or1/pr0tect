"""Exercise private trial authorization and browser downloads without a real update."""
import ast
import contextlib
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).parent

class UpdateTests(unittest.TestCase):
    def test_confirmation(self):
        tree=ast.parse((ROOT/'control.py').read_text())
        tree.body=[n for n in tree.body if getattr(n,'name','')=='confirm_system']
        ns=dict(stable='A',SLOT='B',VERSION=34,net=SimpleNamespace(until=0),
                time=SimpleNamespace(monotonic=lambda:10),writable=contextlib.nullcontext,
                alerts=Mock(),set_boot=Mock(),ENV=Mock())
        ns['ENV'].read_bytes.return_value=b'stable=B\n'
        exec(compile(tree,'control.py','exec'),ns)
        confirm=ns['confirm_system']
        for role,user,wan,end,slot in [('viewer','admin',False,11,'B'),('admin','operator',False,11,'B'),
                ('admin','admin',True,11,'B'),('admin','admin',False,10,'B'),('admin','admin',False,11,'A')]:
            with self.assertRaises(ValueError):
                confirm({'config':[34,slot]},role,user,wan,end)
        ns['set_boot'].assert_not_called()
        confirm({'config':[34,'B']},'admin','admin',False,11)
        self.assertEqual(ns['stable'],'B')
        with self.assertRaises(ValueError):
            confirm({'config':[34,'B']},'admin','admin',False,11)
        ns['set_boot'].assert_called_once_with('B')

    def test_download(self):
        data=b'PR0TOS01'+(35).to_bytes(8,'big')+bytes(108)
        manifest=dict(build=35,size=len(data),sha256=hashlib.sha256(data).hexdigest())
        root='https://raw.githubusercontent.com/agit8or1/pr0tect/main/os/channel/'
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ.get('LAB_CHROMIUM'))
            page=browser.new_page()
            page.set_default_timeout(5000)
            calls=[]
            def serve(route):
                url=route.request.url
                calls.append(url)
                if url=='https://lab.invalid/':
                    return route.fulfill(content_type='text/html',body=(ROOT/'dashboard.html').read_text().replace('BUILD_VALUE','34'))
                if url.endswith('/api'):
                    return route.fulfill(json=dict(role='admin',managementScope='private',revision=1,nics=[],edge=dict(traffic=[]),services={"leases":[],"state":"Disabled"},inspection={"state":"Disabled"},mgmt="eth0",address="10.0.2.15/24",events=[],mem=[],uptime=1))
                if url==root+'stable.json':
                    return route.fulfill(headers={'Access-Control-Allow-Origin':'*'},body=json.dumps(manifest))
                if url==root+manifest['sha256']+'/0.part':
                    return route.fulfill(headers={'Access-Control-Allow-Origin':'*'},body=data)
                if url=='https://lab.invalid/install':
                    assert route.request.post_data_buffer==data
                    return route.fulfill(body='Fixture upload received')
                return route.abort()
            page.route('**/*',serve)
            page.on('dialog',lambda d:d.accept())
            page.goto('https://lab.invalid/')
            page.click('#goupdates')
            page.click('#githubUpdate')
            page.wait_for_function("document.getElementById('progress').textContent==='Fixture upload received'")
            root=root.replace('/main/', '/pr0tect-lab-channel/')
            page.select_option('#updateChannel','development')
            page.evaluate('githubUpdate()')
            self.assertIn(root+'stable.json',calls)
            self.assertIn(root+manifest['sha256']+'/0.part',calls)
            manifest['sha256']='0'*64
            page.evaluate('githubUpdate().catch(e=>e.message)')
            self.assertIn('stopped',page.inner_text('#githubStatus'))
            self.assertEqual(calls.count('https://lab.invalid/install'),2)
            browser.close()

if __name__=='__main__':
    unittest.main()
