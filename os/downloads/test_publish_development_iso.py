import copy
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import publish_development_iso as p


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(Path(__file__).with_name("development-release.json").read_text())

    def test_manifest(self):
        p.validate(self.manifest)
        for change in ("missing_check", "duplicate", "wrong_source", "bad_digest"):
            m = copy.deepcopy(self.manifest)
            if change == "missing_check":
                m["checks"].pop()
            elif change == "duplicate":
                m["checks"][1]["id"] = m["checks"][0]["id"]
            elif change == "wrong_source":
                m["source"] = "0" * 40
            else:
                m["iso"]["sha256"] = "bad"
            with self.subTest(change=change), self.assertRaises(ValueError):
                p.validate(m)

    def test_download_index_monotonic_and_preserves_archive(self):
        n = self.manifest["build"]
        document = ("before\n" + p.INDEX_BEGIN + "\n"
                    f"## Latest verified development ISO — Build {n - 1}\n"
                    + p.INDEX_END + "\nafter\n")
        updated = p.render_index(document, self.manifest)
        self.assertIn("before\n" + p.INDEX_BEGIN, updated)
        self.assertTrue(updated.endswith(p.INDEX_END + "\nafter\n"))
        self.assertIn(f"os-build-{n}/pr0tect-os-{n}.iso", updated)
        self.assertIn(self.manifest["iso"]["sha256"], updated)
        self.assertEqual(p.render_index(updated, self.manifest), updated)
        with self.assertRaises(ValueError):
            p.render_index(updated.replace(f"— Build {n}", f"— Build {n + 1}"), self.manifest)
        with self.assertRaises(ValueError):
            p.render_index(document.replace(p.INDEX_END, ""), self.manifest)

    def test_raw_and_zip_exact_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            target = d / "candidate.iso"
            raw = d / "download"
            raw.write_bytes(b"synthetic")
            expected = {"size": raw.stat().st_size, "sha256": p.sha(raw)}
            p.unpack(raw, target, expected)
            self.assertEqual(target.read_bytes(), b"synthetic")
            target.unlink()
            with zipfile.ZipFile(raw, "w") as z:
                z.writestr(target.name, b"synthetic")
            p.unpack(raw, target, expected)
            self.assertEqual(target.read_bytes(), b"synthetic")
            target.unlink()
            with zipfile.ZipFile(raw, "w") as z:
                z.writestr("../candidate.iso", b"synthetic")
            with self.assertRaises(ValueError):
                p.unpack(raw, target, expected)
            self.assertFalse(target.exists())

    def test_reject_wrong_content(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            raw = d / "download"
            raw.write_bytes(b"synthetic")
            with self.assertRaises(ValueError):
                p.unpack(raw, d / "target", {"size": 9, "sha256": "0" * 64})

    def test_release_asset_validation(self):
        m = self.manifest
        names = (f"pr0tect-os-{m['build']}.iso", f"SHA256SUMS-{m['build']}")
        release = {
            "target_commitish": m["source"], "prerelease": True,
            "assets": [{"name": name, "size": m[key]["size"], "digest": "sha256:" + m[key]["sha256"], "state": "uploaded"}
                       for name, key in zip(names, ("iso", "checksum"))],
        }
        p.checked_release(release, m, names)
        for change in ("digest", "state", "size", "prerelease", "source"):
            r = copy.deepcopy(release)
            if change == "prerelease":
                r["prerelease"] = False
            elif change == "source":
                r["target_commitish"] = "0" * 40
            else:
                r["assets"][0][change] = None
            with self.subTest(change=change), self.assertRaises(ValueError):
                p.checked_release(r, m, names)


if __name__ == "__main__":
    unittest.main()
