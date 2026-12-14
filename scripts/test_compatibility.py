"""Test the versioned profile on the synthetic HTTPS origin only."""
import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account
from pr0tect.compatibility import WORKFLOWS, check, compare, evaluate
from pr0tect.lab import rehearsal
from pr0tect.profile import Invalid


class CompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_opt_in_and_separate_evidence(self):
        asyncio.get_running_loop().slow_callback_duration = 5
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'lab'
            with Account(state).open() as inventory:
                async with rehearsal(state, inventory) as gateway:
                    ca = gateway.tls.public_root
                    with self.assertRaises(Invalid):
                        await compare(gateway, ca, fixture='Apache')
                    with patch('pr0tect.lab.request', return_value=(200, [], b'wrong')) as sent:
                        with self.assertRaises(Invalid):
                            await compare(gateway, ca)
                        self.assertEqual(sent.call_count, 1)
                        self.assertEqual(sent.call_args.args[2:4], ('GET', '/_pr0tect_lab/ready'))
                    # The fixture probe starts a gateway of its own. It must
                    # never bypass an active service's response controller.
                    with self.assertRaisesRegex(Invalid, 'controller'):
                        await check(state, inventory, 'portal', ca, 'IIS')
                    await gateway.close()
                    report = await check(state, inventory, 'portal', ca, 'IIS')
                    self.assertEqual(report['passed'], 6, report['results'])
                    self.assertEqual(report['profile'], 'iis-portal-v1')
                    self.assertIn('RD Gateway', report['exclusions'])
                    self.assertNotIn('HttpOnly', json.dumps(report))
                    self.assertNotIn('realm=', json.dumps(report))
                    saved = [row['metadata'] for row in inventory.events('portal')['events']
                             if row['kind'] == 'workflow_check']
                    self.assertEqual(saved, [report])

    def test_equal_but_wrong_or_changed_responses_fail(self):
        auth, redirect, cookies, delay, upload, api = WORKFLOWS
        for item in WORKFLOWS:
            wrong = (404, [], b'missing')
            self.assertFalse(evaluate(item, wrong, wrong, (1, 1))['passed'])
        a = (200, list(cookies.headers), b'lab response')
        b = (200, list(cookies.headers[:1]), b'lab response')
        self.assertFalse(evaluate(cookies, a, b, (2, 2))['checks']['headers'])
        self.assertFalse(evaluate(cookies, b, b, (1, 1))['passed'])
        self.assertFalse(evaluate(delay, a, a, (10, 1200))['passed'])
        a = (200, [('Date', 'first')], api.payload)
        b = (200, [('Date', 'second')], api.payload)
        self.assertTrue(evaluate(api, a, b, (2, 2))['passed'])
        self.assertFalse(evaluate(api, a, (200, [], b'changed'), (2, 2))['passed'])
