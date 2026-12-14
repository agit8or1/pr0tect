"""Test installer address selection without network access or local address logging."""
from contextlib import redirect_stdout
import io
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pr0tect.management import PRIVATE

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT/'scripts/install-service.sh').read_text()


class InstallAddress(unittest.TestCase):
    def evaluate(self, tag, args, candidates=()):
        code = SCRIPT.split("<<'" + tag + "'\n")[1].split('\n'+tag+'\n')[0]
        records = [dict(flags=['UP'],addr_info=[dict(scope='global',local=str(a),prefixlen=24)])
                   for a in candidates]
        with patch('sys.argv', ['-', *args]), patch('socket.socket'), \
                patch('subprocess.check_output',return_value=json.dumps(records)), redirect_stdout(io.StringIO()) as out:
            exec(compile(code, 'installer', 'exec'), {})
        return out.getvalue().strip()

    def test_detect_or_require_selection(self):
        a, b = (str(n.network_address+42) for n in PRIVATE[:2])
        self.assertEqual(self.evaluate('PY', ['', ''], [a]).split()[0], a)
        for addresses in ([], [a,b]):
            with self.assertRaises(SystemExit):
                self.evaluate('PY', ['', ''], addresses)
        self.assertEqual(self.evaluate('PY',[b,''],[a,b]).split()[0], b)

    def test_repair_keeps_scope_and_adds_only_one_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'clients'
            network = next(PRIVATE[0].subnets(new_prefix=24))
            path.write_text(str(network))
            vm = str(network.network_address+42)
            client = str(PRIVATE[1].network_address+42)
            def repair(value):
                return self.evaluate('PYCODE', [vm, value, str(path)]).splitlines()
            self.assertEqual(repair(client),[str(network),client+'/32'])
            self.assertEqual(repair(vm),[str(network)])
            with self.assertRaises(SystemExit):
                repair(str(ipaddress.IPv4Address(0)))
