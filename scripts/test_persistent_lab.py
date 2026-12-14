"""Real TLS and database checks across independent administrator sessions."""
import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account
from pr0tect import persistent_lab as lab
from pr0tect.__main__ import arguments, execute
from pr0tect.profile import Invalid


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)/'lab'
        self.account = Account(self.state)

    def launch(self,*flags):
        with self.account.open() as inv:
            args = arguments(['--state',str(self.state),'gateway-lab','--once',*flags])
            return execute(args,inv)

    def test_restart_and_repeated_setup(self):
        first = self.launch('--prepare')
        with self.assertRaises(Invalid):
            self.launch('--prepare')
        second = self.launch()
        self.assertEqual((first['starts'],second['starts']),(1,2))
        self.assertEqual(first['certificate'],second['certificate'])
        self.assertEqual((second['status'],second['refused']),(200,421))
        self.assertEqual((second['mode'],second['address']),('monitor','127.0.0.1'))

    def test_no_implicit_seed_or_changed_configuration(self):
        with self.account.open() as inv:
            with self.assertRaises(Invalid):
                lab.verify(inv)
            lab.prepare(inv)
            with inv._db:
                inv._db.execute("UPDATE policies SET revision=2 WHERE service='portal'")
            with self.assertRaises(Invalid):
                lab.verify(inv)

    def test_atomic_setup_and_admin_check(self):
        with self.account.open() as inv:
            with patch.object(inv,'_event',side_effect=Invalid('storage')):
                with self.assertRaises(Invalid):
                    lab.prepare(inv)
            self.assertEqual(inv.snapshot()['services'],[])
            with inv._db:
                inv._db.execute("UPDATE operators SET role='viewer',seed=NULL")
            with self.assertRaises(Invalid):
                lab.prepare(inv)

    def test_resident_shutdown_releases_ports(self):
        async def cycle(inv):
            stop = asyncio.Event()
            with patch('builtins.print') as out:
                task = asyncio.create_task(lab.run(self.state,inv,setup=True,stop=stop))
                for _ in range(100):
                    if task.done() or out.called:
                        break
                    await asyncio.sleep(.05)
                try:
                    passed = await asyncio.to_thread(lab.healthy,self.state)
                finally:
                    stop.set()
                    summary = await asyncio.wait_for(task,10)
                self.assertTrue(passed)
                self.assertTrue(out.called)
                self.assertTrue(summary['stopped'])
        with self.account.open() as inv:
            asyncio.run(cycle(inv))
        self.assertFalse(lab.healthy(self.state))
        self.assertEqual(self.launch()['starts'],2)
