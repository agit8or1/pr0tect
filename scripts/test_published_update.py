"""Release publication checks use only synthetic bytes and never run a shell script."""
import hashlib
import unittest

from check_published_update import software, verify_installers, verify_versions


class Publication(unittest.TestCase):
    def test_increasing_version(self):
        verify_versions('0.1.0-beta.9', '0.1.0-beta.10')
        verify_versions('0.1.0-beta.10', '0.1.0')
        verify_versions('0.1.0', '0.1.1-beta.1')

    def test_stale_or_development_version(self):
        for value in ['0.1.0-beta.7', '0.1.0-beta.6', '0.1.0-beta.8.dev.1', None]:
            with self.subTest(value=value), self.assertRaises(software.Invalid):
                verify_versions('0.1.0-beta.7', value)

    def test_pins(self):
        base = 'https://raw.githubusercontent.com/agit8or1/pr0tect/'
        target = dict(revision='a' * 40, package_sha256='b' * 64)
        package = ("REVISION = '{revision}'\nEXPECTED = '{package_sha256}'\n".format(**target)).encode()
        installer = (base + 'c' * 40 + "/scripts/lab_package.sh -o file\necho '" +
                     hashlib.sha256(package).hexdigest() + "  file'").encode()
        line = (base + 'd' * 40 + '/scripts/install-service.sh -o file; echo "' +
                hashlib.sha256(installer).hexdigest() + '  file"\n').encode()
        files = {'1'*40: line*2, 'd'*40: installer, 'c'*40: package}

        def verify(**changes):
            data = {**files, **changes}
            verify_installers('1'*40, target, lambda rev, path: data[rev])

        verify()
        for revision in files:
            with self.subTest(revision=revision), self.assertRaises(software.Invalid):
                verify(**{revision: line if revision == '1'*40 else files[revision]+b' '})
        target['revision'] = 'e'*40
        with self.assertRaises(software.Invalid):
            verify()

    def test_legacy_browser_candidate_probe(self):
        from pr0tect import managed, waf
        self.assertIs(managed.Firewall, waf.Firewall)
