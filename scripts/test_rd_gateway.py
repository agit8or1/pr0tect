import asyncio
import json
import unittest
from unittest.mock import patch

from pr0tect import rd_gateway_lab as lab
from pr0tect.profile import Invalid


class RemoteTransport(unittest.IsolatedAsyncioTestCase):
    async def test_streams_and_optional_udp(self):
        result = await lab.demo(1,True)
        self.assertGreaterEqual(result['https']['elapsed_ms'],1000)
        self.assertEqual(result['https']['parallel_streams'],2)
        self.assertTrue(result['https']['reconnected'])
        self.assertEqual(result['https']['capacity_denied'],1)
        self.assertEqual(result['udp']['round_trips'],2)
        self.assertEqual(result['udp']['expired'],1)
        for key in ('https','udp'):
            self.assertEqual(result[key]['source_denied'],1)
            self.assertEqual(result[key]['rd_gateway'],'uncovered')
        self.assertEqual(result['authentication'],'unknown')
        self.assertFalse(result['desktop_inspection'] or result['native_client_verified'])
        self.assertNotIn('127.0.0',json.dumps(result))

    async def test_disabled_udp_and_invalid_inputs(self):
        with patch.object(lab,'datagrams',side_effect=AssertionError):
            result = await lab.demo(1)
            self.assertEqual(result['udp'],{'transport':'untested','rd_gateway':'uncovered'})
        for seconds,udp in ((0,True),(3601,False),(True,True),(2,1)):
            with self.assertRaises(Invalid):
                await lab.demo(seconds,udp)

    async def test_failure_does_not_claim_success(self):
        with patch.object(lab,'https',side_effect=asyncio.IncompleteReadError(b'',16)):
            with self.assertRaises(Invalid):
                await lab.demo(1)
