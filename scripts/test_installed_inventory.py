import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

from scripts.installed_inventory import host_packages, inventory


class InstalledInventory(unittest.TestCase):
    def test_package_and_environment(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        release = root/'build'
        app = release/'app'
        app.mkdir(parents=True)
        (release/'run').touch()
        (root/'start').symlink_to(release/'run')
        (app/'sample').write_bytes(b'fixture')
        digest = hashlib.sha256(b'fixture').hexdigest()
        table = hashlib.sha256(('sample\0'+digest+'\n').encode()).hexdigest()
        subject = dict(revision='a'*40, package_sha256=table, requirements={'example':'1'})
        (release/'build.json').write_text(json.dumps(subject))
        package = release/'env/lib/python3.12/site-packages/example-1.dist-info'
        package.mkdir(parents=True)
        (package/'METADATA').write_text('Name: Example\nVersion: 1\n')
        result = inventory(root, subject)
        self.assertTrue(result['package_matches'])
        self.assertFalse(result['deployment_authorized'])
        self.assertEqual(result['missing_or_changed'], [])
        (app/'sample').write_text('changed')
        (package/'METADATA').write_text('Name: Example\nVersion: 2\n')
        result = inventory(root, subject)
        self.assertFalse(result['package_matches'])
        self.assertEqual(result['missing_or_changed'], ['example'])
        (app/'extra').symlink_to(app/'sample')
        with self.assertRaises(ValueError):
            inventory(root, subject)

    def test_host_variants(self):
        for engine in ('libmodsecurity3', 'libmodsecurity3t64'):
            def query(args, **kwargs):
                ok = args[-1] in (engine, 'modsecurity-crs')
                return CompletedProcess(args, 0, 'install ok installed 1' if ok else 'unknown ok not-installed ')
            with patch('subprocess.run', side_effect=query):
                self.assertEqual(host_packages(), {engine:'1', 'modsecurity-crs':'1', 'certbot':None})
