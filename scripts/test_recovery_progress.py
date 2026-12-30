"""Verify that a pre-rollback stall is reported without inventing results."""
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock

from recovery_load import wait_for_rollback_progress


class RecoveryProgressTests(unittest.IsolatedAsyncioTestCase):
    def gateway(self, seen):
        gateway = Mock(seen=seen)
        gateway.report.return_value = dict(observed=seen, connections=199,
                                           errors=2, gaps=1, lost=0,
                                           unrelated='private fixture value')
        return gateway

    async def test_stalled_threshold_is_failure_and_reports_only_known_counters(self):
        gateway = self.gateway(900)
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(TimeoutError):
            await wait_for_rollback_progress(gateway, 'h2', 1300, timeout=.001)
        row = json.loads(output.getvalue())
        self.assertEqual(row['protocol'], 'h2')
        self.assertEqual(row['phase'], 'before-rollback')
        self.assertEqual(row['status'], 'timeout')
        self.assertEqual(row['required'], 1300)
        self.assertEqual(row['observed'], 900)
        self.assertEqual(row['connections'], 199)
        self.assertEqual((row['errors'], row['gaps'], row['lost']), (2, 1, 0))
        self.assertGreaterEqual(row['elapsed_ms'], 0)
        self.assertNotIn('rollback_ms', row)
        self.assertNotIn('private fixture value', output.getvalue())

    async def test_reached_threshold_does_not_emit_failure(self):
        gateway = self.gateway(1300)
        output = StringIO()
        with redirect_stdout(output):
            await wait_for_rollback_progress(gateway, 'http/1.1', 1300)
        self.assertEqual(output.getvalue(), '')
        gateway.report.assert_not_called()
