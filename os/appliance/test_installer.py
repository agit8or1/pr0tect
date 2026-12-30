"""Installer consent and boot-menu regressions, without accessing a disk."""
import subprocess
import unittest
from pathlib import Path

ROOT=Path(__file__).parent

class InstallerTests(unittest.TestCase):
    def test_explicit_consent(self):
        command='. ./install-confirm.sh; confirm_install /dev/vda 2'
        for value in ('y\n','Y\n','yes\n','Yes\n','YES\n'):
            with self.subTest(value=value):
                result=subprocess.run(['sh','-c',command],cwd=ROOT,input=value,text=True,capture_output=True)
                self.assertEqual(result.returncode,0)
                self.assertIn('[y/N]',result.stdout)
        for value in ('','\n','n\n','no\n','1\n','wrong\n','y no\n'):
            with self.subTest(value=value):
                result=subprocess.run(['sh','-c',command],cwd=ROOT,input=value,text=True,capture_output=True)
                self.assertNotEqual(result.returncode,0)

    def test_local_default_exclusive_console(self):
        for cfg in ('install.cfg','disk.cfg'):
            with self.subTest(cfg=cfg):
                text=(ROOT/cfg).read_text()
                self.assertIn('set default=0',text)
                entries=text.split('menuentry ')[1:]
                self.assertIn('local console',entries[0].splitlines()[0])
                for entry in entries:
                    linux=next(line for line in entry.splitlines() if line.strip().startswith('linux '))
                    self.assertEqual(linux.count(' console='),1)
                    self.assertEqual('console=tty0' in linux,'pr0tect.console=local' in linux)
                    self.assertEqual('console=ttyS0,115200' in linux,'pr0tect.console=serial' in linux)

if __name__=='__main__':
    unittest.main()
