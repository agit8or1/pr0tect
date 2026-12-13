"""Transfer only a disposable fictional service configuration between isolated runners."""
import base64
import hashlib
import json
import os
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilot_support import Pilot
from pr0tect.operations import Notices
from pr0tect.publisher import public, delegate, Trust
from pr0tect.recovery import Recovery
from pr0tect.rollout import Stage


class RestoreLab(Pilot, unittest.TestCase):
    def vault(self, stage):
        # Public test vector. The test uses no operator material from any existing workspace.
        key = hashlib.sha256(b'public synthetic ci fixture only').digest()
        return Recovery(stage, {'fixture':key}, 'fixture', Notices('atlas', 'portal'))

    def create(self):
        self.prepare()
        stage = Stage(self.inv, 'portal', self.trust)
        stage.monitor(self.bundle())
        raw = self.vault(stage).seal()
        current = delegate(self.root, 2, public(Ed25519PrivateKey.generate()), [public(self.publisher)])
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            print('synthetic='+base64.b64encode(raw).decode(), file=output)
            print('anchor='+public(self.root), file=output)
            print('authority='+json.dumps(current, separators=(',',':')), file=output)

    def restore(self):
        # Start with no deployed services. Load independent current trust before the backup.
        with self.ledger:
            self.ledger.execute('DELETE FROM delegation')
        authority = json.loads(os.environ['PUBLIC_TEST_AUTHORITY'])
        trust = Trust(self.ledger,os.environ['PUBLIC_TEST_ROOT'])
        trust.recover(authority)
        stage = Stage(self.inv,'portal',trust)
        vault = self.vault(stage)
        result = vault.restore(base64.b64decode(os.environ['SYNTHETIC_BACKUP'],validate=True),
                               self.home/'recovered.sqlite')
        self.assertEqual(result['mode'],'inactive')
        self.assertTrue(result['stale'])
        self.assertFalse(result['listeners'] or result['delivery'])
        self.assertEqual(result['profile']['hostname'],'portal.atlas.example')
        self.assertEqual(result['policy']['mode'],'monitor')
        self.assertEqual(result['trust'],authority['data'])
        self.assertFalse(self.inv._db.execute('SELECT 1 FROM revisions').fetchone())
        self.assertEqual(stage.state,{})
        print('ISOLATED_RESTORE', json.dumps(vault.history[-1]), 'inactive, authority epoch 2, no listeners')


if __name__ == '__main__':
    case = RestoreLab()
    case.setUp()
    try:
        {'create':case.create,'restore':case.restore}[sys.argv[1]]()
    finally:
        case.doCleanups()
