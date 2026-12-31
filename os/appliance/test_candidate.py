"""Synthetic newc regression checks; independent of host ISO tooling."""
import gzip
import io
from pathlib import Path
import stat
import tempfile
import unittest

from build_candidate import transform_cpio, patch_cpio, inspect_cpio

def record(name, payload, mode=stat.S_IFREG | 0o644, links=1):
    name = name.encode()+b'\0'
    values = (0,mode,0,0,links,0,len(payload),0,0,0,0,len(name),0)
    header = b'070701'+b''.join(f'{v:08x}'.encode() for v in values)
    return header+name+bytes(-(110+len(name))%4)+payload+bytes(-len(payload)%4)

def archive(*items):
    return b''.join(items)+record('TRAILER!!!',b'',mode=0)+bytes(12)

class CandidateArchive(unittest.TestCase):
    def test_replacements_and_preserved_authority(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            with gzip.open(p/'old.gz','wb') as f:
                f.write(archive(record('./version',b'30\n'),record('trust.pem',b'public lab authority'),
                                record('console.py',b'old'),record('keep',b'unchanged')))
            patch_cpio(p/'old.gz',p/'new.gz',{'version':b'31\n','console.py':b'new source through aligned boundary'})
            self.assertEqual(inspect_cpio(p/'new.gz',('version','trust.pem','console.py','keep')),
                             {'version':b'31\n','trust.pem':b'public lab authority',
                              'console.py':b'new source through aligned boundary','keep':b'unchanged'})

    def test_reject_missing_duplicate_symlink_hardlink_and_truncation(self):
        for raw in (archive(record('old',b'x')),
                    archive(record('version',b'30'),record('./version',b'30')),
                    archive(record('version',b'x',mode=stat.S_IFLNK|0o777)),
                    archive(record('version',b'x',links=2)),
                    record('version',b'x')[:-2],
                    archive(record('version',b'x'))+b'extra archive'):
            with self.subTest(raw=raw[:24]),self.assertRaises(ValueError):
                transform_cpio(io.BytesIO(raw),io.BytesIO(),{'version':b'31\n'})

if __name__=='__main__':
    unittest.main()
