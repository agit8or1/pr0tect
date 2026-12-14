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

    def test_persistent_volume_scope(self):
        from container_lab import persistent_flags
        flags = persistent_flags('pr0tect-lab-test')
        self.assertTrue(set(RESTRICTIONS)<=set(flags))
        self.assertIn('--log-driver=none',flags)
        self.assertEqual([v for v in flags if v.startswith('--mount')],
            ['--mount=type=volume,source=pr0tect-lab-test,target=/var/lib/pr0tect'])
        for bad in ('','other','/tmp','pr0tect-lab-','pr0tect-lab-a,target=/etc','pr0tect-lab-../x'):
            with self.assertRaises(ValueError):
                persistent_flags(bad)

    def test_temporary_volume_cleanup_on_failure(self):
        from unittest.mock import patch
        from container_lab import restart_check
        volume = 'pr0tect-lab-'+'a'*32
        with patch('container_lab.secrets.token_hex',return_value='a'*32), \
                patch('container_lab.subprocess.check_output',side_effect=[volume.encode(),ValueError()]), \
                patch('container_lab.subprocess.run') as cleanup:
            with self.assertRaises(ValueError):
                restart_check('test')
        self.assertEqual(cleanup.call_args.args[0],['docker','volume','rm',volume])
