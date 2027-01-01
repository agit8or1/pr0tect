"""Real PTY menu interaction: no privileged operations or live appliance."""
import os
import pty
import select
import subprocess
import sys
import termios
import time
import unittest
from pathlib import Path


class KeyboardTests(unittest.TestCase):
    def run_menu(self, sequence, expected):
        fd, slave=pty.openpty()
        before=termios.tcgetattr(slave)
        child=subprocess.Popen([sys.executable,'-c',
            "import console; print('RETURN='+console.menu_choice([(0,'Log out'),(3,'Web'),(4,'Power off'),(9,'Setup')],3),flush=True)"],
            cwd=Path(__file__).parent,stdin=slave,stdout=slave,stderr=slave)
        output=b''
        try:
            deadline=time.monotonic()+5
            while b'Select option:' not in output and time.monotonic()<deadline:
                if select.select([fd],[],[],.1)[0]:output+=os.read(fd,4096)
            self.assertIn(b'Select option:',output)
            for chunk in sequence:
                os.write(fd,chunk)
                time.sleep(.06)
            child.wait(timeout=5)
            while select.select([fd],[],[],.1)[0]:
                output+=os.read(fd,4096)
            self.assertEqual(child.returncode,0)
            self.assertIn(('RETURN='+expected).encode(),output)
            self.assertEqual(termios.tcgetattr(slave),before)
        finally:
            if child.poll() is None:child.kill();child.wait()
            os.close(fd);os.close(slave)

    def test_numeric(self): self.run_menu([b'9\r'],'9')
    def test_arrow(self): self.run_menu([b'\x1b[B',b'\r'],'4')
    def test_backspace(self): self.run_menu([b'8',b'\x7f',b'3\r'],'3')
    def test_blank_no_action(self): self.run_menu([b'\r'],'')
    def test_invalid_then_valid(self): self.run_menu([b'99\r',b'3\r'],'3')
    def test_quit(self): self.run_menu([b'q'],'0')
    def test_escape_then_number(self): self.run_menu([b'\x1b[B',b'\x1b9\r'],'9')
