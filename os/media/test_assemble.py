import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import assemble


class BuildMediaTests(unittest.TestCase):
    def test_verifies_all_files_before_exposing_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            media, output = root / "media", root / "output"
            media.mkdir()
            names = {**{name: b"image" for name in assemble.PARTS},
                     **{name: b"tool" for name in assemble.EXTRAS}}
            for name, value in names.items():
                if name in assemble.PARTS:
                    (media / (name + ".00")).write_bytes(value)
                else:
                    (media / name).write_bytes(value)
            (media / "SHA256SUMS").write_text("".join(
                f"{hashlib.sha256(value).hexdigest()}  {name}\n" for name, value in names.items()),
                encoding="ascii")
            with patch.object(assemble, "PARTS", dict.fromkeys(assemble.PARTS, 1)):
                extra = media / assemble.EXTRAS[-1]
                extra.write_bytes(b"corrupted")
                with self.assertRaisesRegex(ValueError, "Checksum failed"):
                    assemble.assemble(media, output)
                self.assertEqual(list(output.iterdir()), [])
                extra.write_bytes(names[extra.name])
                assemble.assemble(media, output)
                self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, names)
                with self.assertRaises(FileExistsError):
                    assemble.assemble(media, output)


if __name__ == "__main__":
    unittest.main()
