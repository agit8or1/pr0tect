import contextlib
import io
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parent))
import console


class LoginChecks(TestCase):
    def test_enroll_then_check_login(self):
        word='local fixture phrase 087'
        with TemporaryDirectory() as d, patch.object(console,'DB',Path(d)/'admin.bin'), \
                patch.object(console,'password',side_effect=['short',word,'different',word,word,word,'wrong',word]), \
                patch('builtins.input',side_effect=['wrong','admin','admin']), \
                patch.object(console.time,'sleep') as delay, patch.object(console.os,'sync'), \
                contextlib.redirect_stdout(io.StringIO()):
            console.login(contextlib.nullcontext)
            record=console.DB.read_bytes()
            self.assertEqual(len(record),48)
            self.assertNotIn(word.encode(),record)
            self.assertEqual([c.args[0] for c in delay.call_args_list],[2,4])

    def test_damaged_record_does_not_reset(self):
        with TemporaryDirectory() as d, patch.object(console,'DB',Path(d)/'admin.bin'):
            console.DB.write_bytes(b'bad')
            with self.assertRaises(RuntimeError):
                console.login(contextlib.nullcontext)
