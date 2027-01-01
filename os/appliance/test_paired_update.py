"""Isolated test authority. Never publish these fixtures."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from paired_update import authority, pair
from prepare_channel import prepare


class PairedUpdate(unittest.TestCase):
    def test_continuity(self):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)
            key = d/'fixture'
            sp.run(['openssl','genpkey','-algorithm','ED25519','-out',key],check=True)
            pin = hashlib.sha256(sp.check_output(['openssl','pkey','-in',key,'-pubout','-outform','DER'])).hexdigest()
            with self.assertRaises(ValueError):
                authority(key, '0'*64)
            public = authority(key, pin)
            trust = d/'trust.pem'
            trust.write_bytes(public)
            kernel, root = d/'linux', d/'initrd'
            kernel.write_bytes(b'kernel')
            for version in (36,37):
                root.write_bytes(str(version).encode())
                result = pair(kernel,root,version,public,key,d)
                metadata = prepare(result,trust,d/str(version))
                self.assertEqual(metadata['build'],version)
                self.assertEqual(result.read_bytes()[120:],kernel.read_bytes()+root.read_bytes())
            data = result.read_bytes()
            result.write_bytes(data[:-1]+b'x')
            with self.assertRaises(ValueError):
                prepare(result,trust,d/'corrupt')
            self.assertFalse((d/'corrupt').exists())


if __name__ == '__main__':
    unittest.main()
