"""Ensure all surfaces use one numbered development version."""
from datetime import date
import subprocess
import sys
import unittest

import pr0tect


class Versions(unittest.TestCase):
    def test_version_and_history(self):
        versions = pr0tect.RELEASES['versions']
        self.assertEqual(len(versions), len({item['version'] for item in versions}))
        for item in versions:
            self.assertRegex(item['version'], r'^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?$')
            date.fromisoformat(item['date'])
            self.assertTrue(item['title'] and item['changes'])
        revisions = pr0tect.RELEASES['revisions']
        self.assertEqual(len(revisions), len({item['sha'] for item in revisions}))
        for item in revisions:
            self.assertRegex(item['sha'], '^[a-f0-9]{40}$')
        process = subprocess.run([sys.executable, '-m', 'pr0tect', '--version'],
                                 check=True, capture_output=True, text=True)
        self.assertEqual(process.stdout.strip(), 'pr0tect ' + pr0tect.__version__)
