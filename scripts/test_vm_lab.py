import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vm_lab


class GuestTests(unittest.TestCase):
    def test_platform_check(self):
        for name, family in vm_lab.FAMILIES.items():
            with self.subTest(name=name), patch('vm_lab.subprocess.check_output', return_value=family), \
                    patch.object(Path, 'read_text', return_value='a' * 32):
                self.assertEqual(vm_lab.guest(name), 'a' * 32)
            with patch('vm_lab.subprocess.check_output', return_value='docker'):
                with self.assertRaises(vm_lab.Invalid):
                    vm_lab.guest(name)

    def test_transfer_and_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test.json'
            source = 'a' * 32
            dest = 'b' * 32
            digest = vm_lab.create('proxmox', source, 'build', path)
            self.assertNotIn(source, path.read_text())
            with self.assertRaises(FileExistsError):
                vm_lab.create('proxmox', source, 'build', path)
            for platform, machine, build in [('proxmox', source, 'build'),
                                             ('vmware', dest, 'build'),
                                             ('proxmox', dest, 'other')]:
                with self.assertRaises(vm_lab.Invalid):
                    vm_lab.restore(platform, machine, build, path, digest)
            vm_lab.restore('proxmox', dest, 'build', path, digest)
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaises(vm_lab.Invalid):
                vm_lab.restore('proxmox', dest, 'build', path, digest)
