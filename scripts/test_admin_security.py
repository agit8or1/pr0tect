import tempfile
import unittest
from pathlib import Path

from pr0tect.admin_security import DEFAULT, Security
from pr0tect.profile import Invalid


class AdminPolicy(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'security.json'
        self.security = Security(self.path)
        self.peer = '192.0.2.4'

    def save(self, **fields):
        self.security.apply(dict(config=dict(DEFAULT, **fields), revision=self.security.policy.revision),self.peer)

    def test_default_deny_precedence_and_persistence(self):
        for peer in (self.peer, '203.0.113.20','198.51.100.4'):
            self.assertIsNone(self.security.policy.decision(peer))
        self.save(allow='192.0.2.0/24',deny='192.0.2.10',idle=30)
        policy = Security(self.path).policy
        self.assertIsNone(policy.decision(self.peer))
        self.assertTrue(policy.decision('192.0.2.10'))
        self.assertTrue(policy.decision('198.51.100.4'))
        self.assertEqual(policy.config['idle'],30)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)

    def test_country_matching_and_unknown(self):
        file = self.path.with_name('geoip.csv')
        file.write_text('network,country\n203.0.113.0/24,DE\n')
        self.security = Security(self.path,file)
        self.save(mode='block', countries='de',mapping='203.0.113.1/32,CA')
        policy = self.security.policy
        self.assertTrue(policy.decision('203.0.113.2'))
        self.assertIsNone(policy.decision('203.0.113.1'))
        self.save(mode='allow',countries='CA',mapping='192.0.2.0/24,CA',unknown=True)
        self.assertTrue(self.security.policy.decision('198.51.100.4'))
        self.assertTrue(self.security.policy.decision('203.0.113.1'))

    def test_no_lockout_or_stale_write(self):
        old = self.security.policy.revision
        for change in (dict(deny=self.peer),dict(allow='198.51.100.0/24'),
                       dict(mode='block', countries='DE'),dict(mapping='bad'),dict(idle=1),
                       dict(mode='allow',countries='DE',mapping='203.0.113.1,DE',unknown=True)):
            with self.assertRaises(Invalid):
                self.save(**change)
        self.assertFalse(self.path.exists())
        self.save(idle=5)
        with self.assertRaises(Invalid):
            self.security.apply(dict(config=DEFAULT,revision=old),self.peer)
