import io
import json
import os
import tarfile
import unittest

from container_lab import context, check, RECORD, RESTRICTIONS


class ContainerTests(unittest.TestCase):
    def test_restricted_build_context_and_runtime(self):
        with tarfile.open(fileobj=io.BytesIO(context())) as archive:
            self.assertEqual(set(archive.getnames()),set(json.loads(RECORD.read_bytes())['files'])|{'Dockerfile'})
            self.assertTrue(all(m.isfile() and m.mode == 0o444 for m in archive))
            recipe = archive.extractfile('Dockerfile').read().decode()
            self.assertIn('USER 65532:65532',recipe)
            self.assertIn('CMD ["gateway-demo"]',recipe)
        for option in ('--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges=true'):
            self.assertIn(option,RESTRICTIONS)
        self.assertFalse(any(v.startswith(('-v','--volume','--mount','--privileged','--publish'))
                             for v in RESTRICTIONS))

    @unittest.skipUnless(os.getenv('PR0TECT_CONTAINER_TEST') == '1' or (
        os.getenv('GITHUB_ACTIONS') == 'true' and os.getenv('RUNNER_ENVIRONMENT') == 'github-hosted'
        and os.getenv('RUNNER_OS') == 'Linux' and os.getenv('GITHUB_EVENT_NAME') == 'push'
        and os.getenv('GITHUB_REPOSITORY') == 'agit8or1/pr0tect'), 'Needs a disposable Docker host')
    def test_linux_container(self):
        check()
