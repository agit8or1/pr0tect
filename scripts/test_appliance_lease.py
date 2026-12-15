"""Exercise the console state machine against private files, never a live packet filter."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

CLIENT = '192.0.2.75'
FAMILIES = ('opnsense','pfsense')


class Lease(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script = self.root/'lease.sh'
        self.table = self.root/'table'
        self.table.touch()
        self.lock = self.root/'pr0tect-pr0tect_web.lease'
        source = Path(__file__).with_name('appliance_lease.sh').read_text()
        start = source.index('[ "$(uname')
        end = source.index('case "$2"', start)
        # Only this temporary copy replaces platform, time, terminal and packet filter access.
        source = source[:start] + """date() { echo 1800000000; }
sleep() { if [ -f interrupt ]; then kill -TERM "$$"; fi; }
""" + source[end:]
        source = source.replace('/var/run/', './')
        source = source[:source.index('pf_table()')] + """pf_table() {
    case "$1" in
        show) cat table ;;
        add)
            [ ! -f reject ] || return 1
            echo "$2" >> table
            [ ! -f uncertain ] || return 1 ;;

        delete)
            touch deleted
            [ ! -f fail ] || return 1
            awk -v ip="$2" '$1 != ip' table > changed && mv changed table ;;
        *) exit 3 ;;
    esac
}
""" + source[source.index('contains()'):]
        self.assertNotIn('pfctl',source)
        self.script.write_text(source)

    def console(self, family, answer, recover=False, client=CLIENT, expiry=1800000001):
        args = ['sh',str(self.script),family,'web']
        lines = [client]
        if recover:
            args.append('recover')
        else:
            lines.append(str(expiry))
        result = subprocess.run(args,cwd=self.root,input='\n'.join([*lines,answer,'']),text=True,
                                capture_output=True,timeout=5)
        return result.returncode

    def test_normal_end(self):
        for family in FAMILIES:
            self.table.write_text('192.0.2.77\n')
            self.assertEqual(self.console(family,''),0)
            self.assertFalse(self.lock.exists())
            self.assertEqual(self.console(family,'APPROVE'),0)
            self.assertFalse(self.lock.exists())
            self.assertEqual(self.table.read_text(),'192.0.2.77\n')
            self.assertNotEqual(self.console(family,'APPROVE',expiry=1800000000),0)

    def test_interruption(self):
        (self.root/'interrupt').touch()
        for family in FAMILIES:
            self.assertNotEqual(self.console(family,'APPROVE'),0)
            self.assertFalse(self.lock.exists())
            self.assertEqual(self.table.read_text(),'')

    def test_record_survives_failed_removal(self):
        for family in FAMILIES:
            fail = self.root/'fail'
            fail.touch()
            self.assertNotEqual(self.console(family,'APPROVE'),0)
            self.assertTrue((self.lock/'owner').is_file())
            self.assertNotEqual(self.console(family,'REMOVE',True),0)
            fail.unlink()
            self.assertEqual(self.console(family,'',True),0)
            self.assertNotEqual(self.console(family,'REMOVE',True,client='192.0.2.76'),0)
            other = next(x for x in FAMILIES if x != family)
            self.assertNotEqual(self.console(other,'REMOVE',True),0)
            self.assertEqual(self.table.read_text(),CLIENT+'\n')
            self.assertEqual(self.console(family,'REMOVE',True),0)
            self.assertFalse(self.lock.exists())
            self.assertEqual(self.table.read_text(),'')

    def test_live_owner_and_existing_entry(self):
        self.table.write_text(CLIENT+'\n')
        self.assertNotEqual(self.console('opnsense','APPROVE'),0)
        self.lock.mkdir()
        (self.lock/'owner').write_text(f'{os.getpid()} opnsense {CLIENT} 1800000001\n')
        self.assertNotEqual(self.console('opnsense','REMOVE',True),0)
        self.assertEqual(self.table.read_text(),CLIENT+'\n')

    def test_uncertain_addition_retains_record_and_never_auto_deletes(self):
        for family in FAMILIES:
            for marker in ('reject', 'uncertain'):
                with self.subTest(family=family, marker=marker):
                    (self.root/marker).touch()
                    self.assertNotEqual(self.console(family, 'APPROVE'), 0)
                    self.assertTrue((self.lock/'owner').is_file())
                    self.assertFalse((self.root/'deleted').exists())
                    self.assertEqual(self.table.read_text(), '' if marker == 'reject' else CLIENT+'\n')
                    self.assertEqual(self.console(family, 'REMOVE', True), 0)
                    self.assertFalse(self.lock.exists())
                    self.assertEqual(self.table.read_text(), '')
                    (self.root/marker).unlink()
                    (self.root/'deleted').unlink(missing_ok=True)
