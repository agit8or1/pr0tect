"""Unit checks for dependency-ordered boot XFRM module fallback."""
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).with_name('hardware-init.sh').read_text()
PROGRAM = SOURCE.split("<<'P0_XFRM'\n", 1)[1].split('\nP0_XFRM', 1)[0]
# Import definitions only; never load modules on the test host.
SCOPE = {}
exec(compile(PROGRAM.split('\ntry:\n    main()', 1)[0],
             'hardware-init.xfrm', 'exec'), SCOPE)
order = SCOPE['dependency_order']


class BootXfrmTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        prefix = self.root / 'kernel/net'
        prefix.mkdir(parents=True)
        for name in ('xfrm_interface', 'tunnel4', 'tunnel6'):
            (prefix / (name + '.ko.xz')).touch()

    def deps(self, text):
        (self.root / 'modules.dep').write_text(text)

    def test_dependency_order_and_dedup(self):
        self.deps('kernel/net/xfrm_interface.ko.xz: kernel/net/tunnel6.ko.xz kernel/net/tunnel4.ko.xz\n'
                  'kernel/net/tunnel6.ko.xz: kernel/net/tunnel4.ko.xz\n'
                  'kernel/net/tunnel4.ko.xz:\n')
        self.assertEqual([p.name for p in order(self.root, ['xfrm_interface', 'tunnel4'])],
                         ['tunnel4.ko.xz', 'tunnel6.ko.xz', 'xfrm_interface.ko.xz'])

    def test_reject_cycle(self):
        self.deps('kernel/net/xfrm_interface.ko.xz: kernel/net/xfrm_interface.ko.xz\n')
        with self.assertRaises(ValueError):
            order(self.root, ['xfrm_interface'])

    def test_reject_missing_dependency(self):
        self.deps('kernel/net/xfrm_interface.ko.xz: kernel/net/missing.ko.xz\n')
        with self.assertRaises(ValueError):
            order(self.root, ['xfrm_interface'])

    def test_reject_escaping_symlink(self):
        with tempfile.TemporaryDirectory() as outside:
            foreign = Path(outside) / 'xfrm_interface.ko.xz'
            foreign.touch()
            target = self.root / 'kernel/net/xfrm_interface.ko.xz'
            target.unlink()
            target.symlink_to(foreign)
            self.deps('kernel/net/xfrm_interface.ko.xz:\n')
            with self.assertRaises(ValueError):
                order(self.root, ['xfrm_interface'])


if __name__ == '__main__':
    unittest.main()
