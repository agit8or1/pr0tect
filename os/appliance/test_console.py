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


class ManagementListener(TestCase):
    def test_reopen_after_rejection_without_sharing_live_port(self):
        import socket
        import ui

        with socket.socket() as first, socket.socket() as client:
            ui.bind_management(first, ('127.0.0.1', 0))
            first.listen(1)
            address = first.getsockname()
            with socket.socket() as duplicate, self.assertRaises(OSError):
                ui.bind_management(duplicate, address)
            client.settimeout(3)
            client.connect(address)
            with first.accept()[0] as accepted:
                accepted.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b'')
        with socket.socket() as second:
            ui.bind_management(second, address)
            second.listen(1)
