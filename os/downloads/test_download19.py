"""Regression tests for pinned Build 19 downloads; no network required."""
from contextlib import chdir
from pathlib import Path
import io
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import download19 as download

ROOT = Path(__file__).resolve().parents[2]


class MediaDownloadTests(unittest.TestCase):
    def test_pinned_media_survives_branch_cleanup(self):
        revision = download.BASE.split("/")[-4]
        subprocess.run(["git", "merge-base", "--is-ancestor", revision, "HEAD"],
                       cwd=ROOT, check=True)

        def tracked_part(url, timeout):
            self.assertTrue(url.startswith(download.BASE))
            path = "os/media/" + url.removeprefix(download.BASE)
            return io.BytesIO(subprocess.check_output(
                ["git", "show", f"{revision}:{path}"], cwd=ROOT))

        with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(
                download, "urlopen", side_effect=tracked_part):
            for kind, (name, size) in download.FILES.items():
                download.retrieve(kind)
                self.assertEqual(Path(name).stat().st_size, size)
                with self.assertRaises(FileExistsError):
                    download.retrieve(kind)

    def test_corrupt_download_does_not_publish_output(self):
        with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(
                download, "urlopen", return_value=io.BytesIO(b"short")):
            name, _ = download.FILES["iso"]
            with self.assertRaisesRegex(ValueError, "Wrong size"):
                download.retrieve("iso")
            self.assertFalse(Path(name).exists())


if __name__ == "__main__":
    unittest.main()
