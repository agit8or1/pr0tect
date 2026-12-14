"""Exercise update review and atomic switch without external network access."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from pr0tect import software as sw


class Updates(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.root / 'initial'
        self.revision = 'b' * 40
        for name, rev in [('initial', 'a' * 40), ('candidate', self.revision)]:
            folder = self.root / name
            app = folder / 'app'
            (app / 'pr0tect').mkdir(parents=True)
            (app / 'pr0tect/__main__.py').write_text('# ' + rev)
            (app / 'pr0tect/software.py').write_text('# update')
            (app / 'requirements.txt').write_text('same')
            (folder / 'env').mkdir()
            (folder / 'run').write_text('unchanged')
            self.doc = dict(project=sw.PROJECT, schema='pr0tect-reviewed-build-v1',
                            revision=rev, package_sha256=sw.table(app))
            (folder / 'build.json').write_text(json.dumps(self.doc))
        self.link = self.root / 'start'
        self.link.symlink_to(self.base / 'run')
        self.up = sw.Software(self.base)
        self.app = self.root / 'candidate/app'
        self.enterContext(patch.object(sw, 'download', side_effect=self.fetch))
        self.run_test = self.enterContext(patch.object(subprocess, 'run'))
        self.enterContext(patch('builtins.print'))

    def fetch(self, url, limit):
        if url == sw.HEAD:
            return json.dumps(dict(ref='refs/heads/' + sw.BRANCH, object=dict(sha='c'*40))).encode()
        if url.startswith(sw.API + '/compare/'):
            return json.dumps(dict(status=getattr(self,'status','ahead'), merge_base_commit=dict(sha='a'*40))).encode()
        if url == sw.MANIFEST.format('c'*40):
            return json.dumps(self.doc).encode()
        self.assertEqual(url, sw.ARCHIVE + self.revision)
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, 'w') as archive:
            for file in self.app.rglob('*'):
                if file.is_file():
                    archive.write(file, f'pr0tect-{self.revision}/' + file.relative_to(self.app).as_posix())
        return blob.getvalue()

    def review(self):
        result = self.up.check('check')
        code = self.up.review[2]
        self.assertNotIn(code, json.dumps(result))
        return code.encode()

    def test_install_restart_and_rollback(self):
        self.up.select('install', self.review())
        self.assertTrue(self.up.status()['restart'])
        new = sw.Software(self.link.resolve().parent)
        self.assertEqual(new.check('check')['state'], 'current')
        self.assertEqual(new.check('previous')['operation'], 'rollback')
        new.select('rollback', new.review[2].encode())
        self.assertEqual(self.link.resolve(), self.base / 'run')
        self.assertEqual(self.run_test.call_count, 2)

    def test_wrong_expired_replayed_and_wrong_operation(self):
        code = self.review()
        for op, attempt in [('install', b'bad'), ('install', code)]:
            with self.assertRaises(sw.Invalid):
                self.up.select(op, attempt)
        with self.assertRaises(sw.Invalid):
            self.up.select("rollback", self.review())
        code = self.review()
        with patch.object(sw.time, 'monotonic', return_value=float('inf')), self.assertRaises(sw.Invalid):
            self.up.select('install', code)
        self.run_test.assert_not_called()
        self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_failure_preserves_working_build(self):
        for name in ('pr0tect/__main__.py', 'requirements.txt'):
            file = self.app / name
            old = file.read_bytes()
            file.write_bytes(b'changed')
            with self.assertRaises(sw.Invalid):
                self.up.select('install', self.review())
            file.write_bytes(old)
        self.run_test.assert_not_called()
        self.run_test.side_effect = subprocess.TimeoutExpired('test', 60)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.up.select('install', self.review())
        self.assertFalse(list(self.root.glob('update-*')))
        self.assertEqual(self.link.resolve(), self.base / 'run')

    def test_scope_and_path(self):
        for field, value in [('project', 'wrong'), ('revision', '../other'), ('package_sha256', '')]:
            with patch.dict(self.doc, {field: value}), self.assertRaises(sw.Invalid):
                self.up.check('check')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr(f'pr0tect-{self.revision}/pr0tect/../../outside', b'bad')
        with self.assertRaises(sw.Invalid):
            sw.unpack(buf.getvalue(), self.revision, self.root / 'dest')
        self.assertFalse((self.root / 'outside').exists())

    def test_stale_manifest_never_becomes_an_update(self):
        for self.status in ('behind', 'diverged', 'identical'):
            with self.assertRaises(sw.Invalid):
                self.up.check('check')
            self.assertIsNone(self.up.review)
        self.run_test.assert_not_called()
