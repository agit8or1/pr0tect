"""Inventory-scoped relationship checks with no network traffic."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account, save
from pr0tect import dependencies
from pr0tect.__main__ import arguments, execute
from pr0tect.profile import Invalid

SAMPLE = json.loads((Path(__file__).resolve().parents[1]/'examples/atlas.json').read_bytes())


class ServiceLinks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.account = Account(Path(tmp.name)/'lab')
        ctx = self.account.open()
        self.inv = ctx.__enter__()
        self.addCleanup(ctx.__exit__,None,None,None)
        for name in ['portal','billing','auth','search']:
            save(self.inv,json.dumps(dict(SAMPLE,service=name,hostname=name+'.atlas.example')).encode())

    def cli(self,*args):
        return execute(arguments(['health-dependencies',*args]),self.inv)

    def test_cli_history_and_reopen(self):
        self.cli('portal','--requires','billing','auth')
        self.cli('portal','--requires','auth','billing')
        with self.account.open() as reopened:
            rows = execute(arguments(['health-report']),reopened)['services']
            self.assertEqual(rows[0]['service'],'portal')
            self.assertEqual(rows[0]['requires'],['auth','billing'])
            self.assertEqual(rows[0]['state'],'unchecked')
            self.assertTrue(rows[0]['attention'])
        self.cli('portal','--clear')
        events = [r['metadata'] for r in self.inv.events('portal')['events'] if r['kind']=='dependency_change']
        self.assertEqual(len(events),2)
        self.assertEqual(events[0]['before'],['auth','billing'])
        self.assertEqual(events[0]['after'],[])

    def test_reject_cycles_and_invalid_choices(self):
        self.cli('portal','--requires','billing')
        self.cli('billing','--requires','auth')
        for targets in (['portal'],['billing'],['auth'],['search','search'],['other'],['search']*9,'search'):
            with self.assertRaises(Invalid):
                dependencies.update(self.inv,'auth',targets)
        self.assertNotIn('auth',dependencies.read(self.inv))

    def test_indirect_impact_and_maintenance(self):
        self.cli('portal','--requires','billing','search')
        self.cli('billing','--requires','auth')
        self.cli('search','--requires','auth')
        for state,attention in [('down',True),('stale',True),('healthy',False),('maintenance',False)]:
            rows = [dict(service=k,state=state if k=='auth' else 'healthy',attention=False)
                    for k in ['portal','billing','search','auth']]
            with patch('pr0tect.health_watch.probe') as probe:
                dependencies.annotate(self.inv,rows)
                probe.assert_not_called()
            self.assertEqual(rows[0]['state'],'healthy')
            self.assertEqual(rows[0]['attention'],attention)
            self.assertEqual(rows[-1]['required_by'],['billing','search'])
            self.assertEqual(rows[0]['upstream_issues'],[] if state=='healthy' else
                             [dict(service='auth',state=state,direct=False)])

    def test_audit_failure_rolls_back(self):
        with patch.object(self.inv,'_event',side_effect=Invalid('audit')):
            with self.assertRaises(Invalid):
                self.cli('portal','--requires','billing')
        self.assertFalse(dependencies.read(self.inv))

    def test_tamper_and_permission_checks(self):
        self.cli('portal','--requires','billing')
        with self.inv._db:
            self.inv._db.execute("UPDATE service_dependencies SET body='[]'")
        with self.assertRaises(Invalid):
            execute(arguments(['health-report']),self.inv)
        with self.inv._db:
            self.inv._db.execute('UPDATE operators SET enabled=0')
        with self.assertRaises(Invalid):
            dependencies.read(self.inv)
