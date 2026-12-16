"""Offline checks for the CI trust boundary and dependency inventory."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ROOT / ".github/locks"


def pins(text: str, *, hashed: bool = True) -> dict[str, str]:
    """Accept only this project's exact pins, never pip directives or URLs."""
    pattern = r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([0-9][A-Za-z0-9.+-]*)"
    if hashed:
        pattern += r" --hash=sha256:[0-9a-f]{64}"
    result = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(
                "Expected an exact package pin and the required hash format"
            )
        name = re.sub(r"[-_.]+", "-", match[1].lower())
        if name in result:
            raise ValueError("Duplicate package")
        result[name] = match[2]
    if not result:
        raise ValueError("Empty inventory")
    return result


class Engineering(unittest.TestCase):
    def test_inventory(self):
        runtime = pins((LOCKS / "runtime.txt").read_text())
        self.assertEqual(
            runtime, pins((ROOT / "requirements.txt").read_text(), hashed=False)
        )
        browser = pins((LOCKS / "test.txt").read_text())
        self.assertIn("playwright", browser)
        for name in runtime.keys() & browser.keys():
            self.assertEqual(runtime[name], browser[name])
        self.assertTrue(
            {"ruff", "pip-audit"} <= pins((LOCKS / "quality.txt").read_text()).keys()
        )
        pins((ROOT / "scripts/media-requirements.txt").read_text())

    def test_reject_unsafe_or_missing_pins(self):
        suffix = " --hash=sha256:" + "a" * 64
        for case in (
            "",
            "# empty",
            "--index-url https://invalid",
            "pkg==1",
            "pkg>=1" + suffix,
            "pkg==1" + suffix[:-1],
            "A-b==1" + suffix + "\na_b==2" + suffix,
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                pins(case)

    def test_action_references(self):
        workflows = ROOT / ".github/workflows"
        for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
            text = path.read_text()
            with self.subTest(workflow=path.name):
                self.assertNotIn("pull_request_target", text)
                self.assertNotRegex(text, r"(?m)^\s*[^#\n]+:\s*(?:write|write-all)\s*$")
                for action in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*(\S+)", text):
                    self.assertRegex(action, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
                self.assertEqual(
                    text.count("actions/checkout@"),
                    text.count("persist-credentials: false"),
                )


if __name__ == "__main__":
    unittest.main()
