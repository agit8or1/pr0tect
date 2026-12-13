"""VM planning is local. Exercise real resource files in isolated fixtures."""
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pr0tect import dashboard, sizing
from pr0tect.__main__ import arguments, run


class SizingTests(unittest.TestCase):
    def setUp(self):
        base = TemporaryDirectory()
        self.addCleanup(base.cleanup)
        self.root = Path(base.name)

    def limit(self, path, value):
        file = self.root/path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(str(value))

    def read(self, group='0::/vm/app'):
        return sizing.ceilings(64, 256*sizing.GIB, group, self.root)

    def test_large_machine_and_nested_quotas(self):
        self.assertEqual(self.read(), dict(cpu=64, ram=256))
        self.limit('cpu.max','max 100000')
        self.limit('memory.max','max')
        self.limit('vm/cpu.max','4099000 100000')
        self.limit('vm/app/cpu.max','4800000 100000')
        self.limit('vm/memory.max',160*sizing.GIB)
        self.limit('vm/app/memory.max',128*sizing.GIB)
        self.assertEqual(self.read(), dict(cpu=40, ram=128))
        self.assertEqual(sizing.ceilings(2,4*sizing.GIB,'0::/vm/app',self.root), dict(cpu=2,ram=4))

    def test_legacy_and_fractional_quotas(self):
        self.limit('cpu,cpuacct/vm/cpu.cfs_quota_us',50000)
        self.limit('cpu,cpuacct/vm/cpu.cfs_period_us',100000)
        self.limit('memory/vm/memory.limit_in_bytes',512*1024*1024)
        self.assertEqual(self.read('1:cpu,cpuacct:/vm\n2:memory:/vm'), dict(cpu=0,ram=0))
        self.assertIsNone(sizing.ceilings(0,0,'',self.root))

    def test_missing_or_unavailable_host_data(self):
        self.limit('cpu.max','oops')
        self.limit('memory.max','max')
        self.assertEqual(self.read('0::/../../invalid'),dict(cpu=64,ram=256))
        self.assertEqual(self.read(''),dict(cpu=64,ram=256))

    def test_machine_is_only_in_the_live_dashboard(self):
        def initial(token):
            html = dashboard.document({}, token)
            return json.loads(re.search(rb'type="application/json">(.*?)</script>',html)[1])
        with patch.object(sizing, 'hardware', return_value=dict(cpu=48,ram=384)) as probe:
            self.assertIsNone(initial('')['machine'])
            probe.assert_not_called()
            self.assertEqual(initial('test')['machine'], dict(cpu=48,ram=384))
            probe.assert_called_once()

    def test_dedicated_offline_export(self):
        file = self.root/'wizard.html'
        args = arguments(['sizing', '--export', str(file)])
        with patch.object(sizing, 'hardware', side_effect=AssertionError):
            self.assertEqual(run(args), {'planner':str(file)})
            with self.assertRaises(FileExistsError):
                run(args)
        page = file.read_text()
        self.assertIn(sizing.asset('sizing.js'),page)
        self.assertIn("connect-src 'none'",page)
        self.assertNotRegex(page, 'fetch\\(|localStorage|/api/|atlas\\.|application/json">')
        self.assertNotIn('@@',page)
