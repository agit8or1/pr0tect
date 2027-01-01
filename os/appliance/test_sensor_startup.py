"""Regression tests for startup diagnostics and fail-closed child cleanup."""
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

import sensor


class InspectionStartupTest(unittest.TestCase):
    def test_bounded_diagnostics(self):
        self.assertIn('illegal instruction', sensor.startup_failure(-signal.SIGILL))
        self.assertIn('CPU compatibility', sensor.startup_failure(-signal.SIGILL))
        self.assertIn('deadline', sensor.startup_failure(None))
        self.assertIn('signal 15', sensor.startup_failure(-signal.SIGTERM))
        self.assertIn('status 2', sensor.startup_failure(2))

    def run_start(self, returncodes, ready=False, vanish=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / 'ids' / 'eve.json'
            events.parent.mkdir()
            status = root / 'proc-status'
            if not vanish:
                status.write_text('Uid:\t65532\t65532\t65532\t65532\n')
            proc = Mock(pid=123)
            proc.poll.side_effect = returncodes

            def fake_path(*parts):
                if parts[0] == '/proc':
                    return status
                return root / str(parts[0]).lstrip('/')

            def spawn(*args, **kwargs):
                if ready:
                    events.touch()
                return proc

            with patch.object(sensor,'DIR',events.parent), patch.object(sensor,'EVENTS',events), \
                 patch.object(sensor,'Path',side_effect=fake_path), patch.object(sensor.os,'chown'), patch.object(sensor.os,'chmod'), \
                 patch.object(sensor.subprocess,'Popen',side_effect=spawn), patch.object(sensor.time,'sleep'), \
                 patch.object(sensor.lan,'stop') as stop:
                c={'lan':'test0','advanced':{'inspect':{'catalog':[],'assets':[],'approved':[],
                      'training':[],'protocols':['dns']}}}
                try:
                    value=sensor.start(c)
                except ValueError as exc:
                    stop.assert_called_once_with(proc)
                    return str(exc)
                self.assertIs(value,proc)
                stop.assert_not_called()
                return 'ready'

    def test_sigill_rejected_and_child_cleaned(self):
        self.assertIn('illegal instruction', self.run_start([-signal.SIGILL,-signal.SIGILL]))

    def test_child_dies_during_uid_read(self):
        self.assertIn('status 2', self.run_start([None,2],ready=True,vanish=True))

    def test_dead_child_not_accepted_as_ready(self):
        self.assertIn('signal 15', self.run_start([None,-signal.SIGTERM,-signal.SIGTERM,-signal.SIGTERM],ready=True))

    def test_ready_child(self):
        self.assertEqual('ready', self.run_start([None,None],ready=True))

    def test_timeout_cleans_child(self):
        self.assertIn('deadline', self.run_start([None]*151))


if __name__=='__main__':
    unittest.main()
