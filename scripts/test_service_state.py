import json
from pathlib import Path
import tempfile
import unittest

from lab_support import Account
from pr0tect.lab import rehearsal
from pr0tect.onboarding import DemoServices
from pr0tect.service_state import save, restore
from pr0tect.profile import Invalid
from test_onboarding import FIELDS


class ServiceRestart(unittest.IsolatedAsyncioTestCase):
    async def test_cold_start(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / 'services.json'
        for step in range(3):
            state = root / str(step)
            with Account(state).open() as inv:
                async with rehearsal(state, inv) as gateway:
                    services = DemoServices(gateway)
                    try:
                        if step == 0:
                            for key in ('billing', 'reports'):
                                result = await services.action('test', dict(FIELDS, service=key, hostname=key+'.test'))
                                await services.action('save', dict(ticket=result['ticket'], seconds=60))
                            await services.action('stop', dict(service='reports'))
                            await services.action('dependencies', dict(service='billing', requires=['reports']))
                            save(services, path)
                            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                            self.assertNotIn(result['ticket'], path.read_text())
                            self.assertNotIn('upstream', path.read_text())
                        elif step == 1:
                            await restore(services, path)
                            self.assertEqual(set(services.active), {'billing'})
                            self.assertEqual(services.watches['billing'].interval, 60)
                            self.assertEqual(services.snapshot()[0]['requires'], ['reports'])
                            self.assertEqual(len(services.records), 2)
                        else:
                            doc = json.loads(path.read_bytes())
                            doc['services'][0]['fields']['upstream'] = 'external'
                            path.write_text(json.dumps(doc))
                            with self.assertRaises(Invalid):
                                await restore(services, path)
                            self.assertFalse(services.active)
                    finally:
                        await services.close()
