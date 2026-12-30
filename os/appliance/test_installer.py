"""Installer consent and boot-menu regressions, without accessing a disk."""
import subprocess
import runpy
import struct
import shutil
import tempfile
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

    def test_bios_embedding_preserves_partition_and_rejects_unexpected_templates(self):
        embed=runpy.run_path(str(ROOT/'embed-bios.py'))['embed']
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            disk=folder/'disk'
            boot=folder/'boot'
            core=folder/'core'
            mbr=bytearray(512)
            struct.pack_into('<B3sB3sII',mbr,446,128,b'\xfe\xff\xff',239,b'\xfe\xff\xff',2048,768*2048)
            struct.pack_into('<B3sB3sII',mbr,462,0,b'\xfe\xff\xff',131,b'\xfe\xff\xff',769*2048,512*2048)
            mbr[510:]=b'\x55\xaa'
            with disk.open('wb') as f:
                f.truncate(1281*1024*1024)
                f.write(mbr)
                f.seek(1048576)
                f.write(b'FAT partition')
            template=bytearray(512)
            template[0]=0xeb
            template[510:]=b'\x55\xaa'
            struct.pack_into('<Q',template,0x5c,1)
            boot.write_bytes(template)
            payload=bytearray(1024)
            struct.pack_into('<QHH',payload,500,2,1,0x820)
            core.write_bytes(payload)
            embed(disk,boot,core)
            with disk.open('rb') as f:
                self.assertEqual(f.read(1),b'\xeb')
                f.seek(440)
                self.assertEqual(f.read(72),mbr[440:])
                self.assertEqual(f.read(1024),payload)
                f.seek(1048576)
                self.assertEqual(f.read(13),b'FAT partition')
            with self.assertRaises(ValueError):
                embed(disk,boot,core)  # not a fresh image
            payload[500]=3
            core.write_bytes(payload)
            with self.assertRaises(ValueError):
                embed(disk,boot,core)

    @unittest.skipUnless(shutil.which('cc'),'C compiler required for scanner test')
    def test_read_only_blank_scan_and_nonblank_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td); binary=folder/'disk-blank'; disk=folder/'disk'
            subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror','-o',str(binary),str(ROOT/'disk-blank.c')],check=True)
            with disk.open('wb') as f:f.truncate(2048*1024*1024)
            self.assertEqual(subprocess.run([binary,disk],capture_output=True).returncode,0)
            for offset in (0,1281*1024*1024-1,2048*1024*1024-1):
                with disk.open('r+b') as f:f.seek(offset);f.write(b'X')
                self.assertEqual(subprocess.run([binary,disk],capture_output=True).returncode,1)
                with disk.open('r+b') as f:
                    f.seek(offset);self.assertEqual(f.read(1),b'X');f.seek(offset);f.write(b'\0')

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
