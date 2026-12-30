"""Exercise role enforcement at the supervisor boundary with disposable records."""
import base64
from contextlib import nullcontext, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import Mock, patch

import console
import incidents
import operators


def state():
    return dict(nics=[], config=None, health=None, edge={}, services=dict(state='Disabled'),
                inspection=dict(state='Disabled'), mem=['MemTotal: 100 kB', 'MemAvailable: 50 kB'])


class OperatorTests(TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for obj, key, filename in [(operators, 'USERS', 'users.json'), (operators, 'SETTINGS', 'prefs.json'),
                                   (console, 'DB', 'admin.bin')]:
            self.enterContext(patch.object(obj, key, root / filename))
        self.enterContext(patch('os.sync'))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.clock = self.enterContext(patch('time.time', return_value=60))
        self.seed = bytes(range(20))
        self.word = 'an isolated sample credential'
        self.net = Mock()
        self.net.state.side_effect = state
        self.net.rpc.side_effect = lambda request: state()
        self.alerts = incidents.Incidents()

    def rpc(self, op, config=None, actor='admin', role='admin'):
        return operators.dispatch(self.net, self.alerts, actor, role, dict(op=op, config=config),
                                  nullcontext, 900)

    def create(self, correct=True):
        with patch('builtins.input', side_effect=['casey', 'viewer', 'casey']), \
                patch('secrets.token_bytes', side_effect=[bytes(16), self.seed]), \
                patch.object(console, 'password', side_effect=[self.word, self.word,
                             console.otp(self.seed, 2) if correct else 'invalid']):
            operators.create(nullcontext)

    def test_enrollment_replay_and_disable(self):
        with self.assertRaises(ValueError):
            self.create(False)
        self.assertFalse(operators.USERS.exists())
        self.create()
        self.assertNotIn(self.word, operators.USERS.read_text())
        self.assertIsNone(operators.verify('casey', 'incorrect', nullcontext))
        with patch.object(console, 'password', return_value=console.otp(self.seed, 2)):
            self.assertIsNone(operators.verify('casey', self.word, nullcontext))
        self.clock.return_value = 90
        with patch.object(console, 'password', return_value=console.otp(self.seed, 3)):
            self.assertEqual(operators.verify('casey', self.word, nullcontext), 'viewer')
            self.assertIsNone(operators.verify('casey', self.word, nullcontext))
        view = self.rpc('state')
        self.assertEqual(set(view['accounts'][1]), {'name', 'enabled', 'role', 'mfa'})
        self.assertNotIn(self.seed.hex(), json.dumps(view))
        self.assertNotIn(base64.b32encode(self.seed).decode(), json.dumps(view))
        data = dict(action='disable', name='casey', before=view['accounts'])
        for denied in [dict(data, name='admin'), dict(data, action='remove'), dict(data, action='promote')]:
            with self.assertRaises(ValueError):
                self.rpc('account', denied)
        with self.assertRaises(ValueError):
            self.rpc('account', data, actor='another')
        after = self.rpc('account', data)
        self.assertIsNone(operators.verify('casey', self.word, nullcontext))
        with self.assertRaises(ValueError):
            self.rpc('account', data)
        self.rpc('account', dict(data, before=after['accounts'], action='remove'))
        self.assertFalse(operators.users())

    def test_viewer_is_read_only(self):
        self.assertEqual(self.rpc('state', actor='casey', role='viewer')['accounts'], [])
        for op in ['apply', 'preview', 'standby', 'preferences', 'account', 'ack', 'guard', 'confirm']:
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.rpc(op, dict(role='admin'), actor='casey', role='viewer')
        self.net.rpc.assert_called_once()

    def test_settings_round_trip_and_stale_write(self):
        p = operators.settings()
        for fields in [dict(name='\n'), dict(site='<em>'), dict(minutes=31), dict(idle=False),
                       dict(refresh=0), dict(failures=6), dict(memory=100), dict(url='external')]:
            with self.assertRaises(ValueError):
                self.rpc('preferences', dict(before=p, value=dict(p, **fields)))
        data = dict(before=p, value=dict(p, name='Lab 2', minutes=8))
        self.rpc('preferences', data)
        self.assertEqual(operators.settings(), data['value'])
        with self.assertRaises(ValueError):
            self.rpc('preferences', data)

    def test_incidents_acknowledge_recover_recur(self):
        s = state()
        s.update(config=dict(wan='eth0', lan='eth1'), forward=True, edge=dict(lease=0),
                 health=dict(active=None, samples=[-4]))
        first = self.alerts.sample(s, 80)
        self.assertEqual(len(first['open']), 3)
        self.assertEqual(self.alerts.sample(s, 80), first)
        number = first['open'][0]['id']
        self.alerts.acknowledge(number, 'casey')
        self.assertEqual(self.alerts.sample(s, 80)['open'][0]['ack'], 'casey')
        self.assertFalse(self.alerts.sample(state(), 80)['open'])
        reopened = self.alerts.sample(s, 80)['open'][0]
        self.assertNotEqual(reopened['id'], number)
        self.assertIsNone(reopened['ack'])
        for _ in range(80):
            self.alerts.event('test')
        self.assertEqual(len(self.alerts.history), 64)
        self.alerts.acknowledge(reopened['id'], 'admin')

    def test_memory_and_sensor(self):
        s = state()
        s['inspection'] = dict(state='Stopped', alerts=[['stamp', 'signature']])
        result = self.alerts.sample(s, 50)
        self.assertEqual(len(result['open']), 2)
        self.assertEqual(result['history'][0]['message'], 'Suricata · signature')
        self.assertEqual(len(self.alerts.sample(s, 50)['history']), 3)
