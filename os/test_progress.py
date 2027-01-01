import copy
import json
import unittest
from pathlib import Path
import progress


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path(__file__).with_name("development-progress.json").read_text())

    def test_counts_and_consistency(self):
        progress.validate(self.data)
        c, closed, total = progress.overview(self.data)
        self.assertEqual(sum(c.values()), total)
        self.assertEqual(closed, sum(all(t["state"] == "verified" for t in p["tasks"]) for p in self.data["phases"]))
        self.assertIn(f"{c['verified']}/{total} tracked task groups verified", progress.summary(self.data))
        self.assertIn(f"{c['verified']}/{total} task groups verified", progress.render(self.data))

    def test_invalid_state_and_missing_evidence(self):
        for field, bad in [("state", "done"), ("evidence", "")]:
            data = copy.deepcopy(self.data)
            data["phases"][0]["tasks"][0][field] = bad
            with self.assertRaises(ValueError):
                progress.validate(data)

    def test_readme_preserves_unrelated_content(self):
        original = "before\n" + progress.BEGIN + "\nold\n" + progress.END + "\nafter"
        updated = progress.update_readme(original, self.data)
        self.assertTrue(updated.startswith("before\n"))
        self.assertTrue(updated.endswith("\nafter"))
        self.assertEqual(updated, progress.update_readme(updated, self.data))
        with self.assertRaises(ValueError):
            progress.update_readme("no markers", self.data)


if __name__ == "__main__":
    unittest.main()
