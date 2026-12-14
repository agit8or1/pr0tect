"""Exercise the service wizard through real local TLS, SQLite and the session HTTP API."""
import asyncio
import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account
from pr0tect import onboarding
from pr0tect.__main__ import arguments, execute
from pr0tect.dashboard import Dashboard
from pr0tect.lab import rehearsal
from pr0tect.profile import Invalid

FIELDS = dict(service='billing',hostname='billing.test',product='Apache',owner='Web team',
              build='2.4-lab',path='/preview')


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 4
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)/'lab'
        self.account = Account(state)
        ctx = self.account.open()
        self.inv = ctx.__enter__()
        self.addCleanup(ctx.__exit__,None,None,None)
        fixture = rehearsal(state,self.inv)
        self.gw = await fixture.__aenter__()
        self.addAsyncCleanup(fixture.__aexit__,None,None,None)
        self.wizard = onboarding.Wizard(self.inv,self.gw.origin.geturl(),self.gw.tls.public_root)

    def absent(self):
        for table in ('revisions','policies','events'):
            self.assertEqual(self.inv._db.execute(
                f"SELECT count(*) FROM {table} WHERE service='billing'").fetchone()[0],0)

    async def test_approval_and_persistent_monitor(self):
        result = await self.wizard.test(FIELDS)
        self.absent()
        self.assertEqual((result['status'],result['refused']),(200,421))
        result['hostname'] = 'changed.test'
        self.wizard.save(result['ticket'])
        with self.assertRaises(Invalid):
            self.wizard.save(result['ticket'])
        with self.account.open() as reopened:
            self.assertEqual(reopened.show('billing')['profile']['hostname'],'billing.test')
            policy = reopened.show('billing',policy=True)['policy']
            self.assertEqual(policy['mode'],'monitor')
            self.assertEqual(policy['routes'][0]['methods'],['GET','HEAD'])
            log = reopened.events('billing')['events']
            self.assertEqual([r['kind'] for r in log],['onboarding'])
            self.assertNotIn(result['ticket'],str(log))
            self.assertNotIn('lab response',str(log))

    async def test_expiry_and_forgery(self):
        result = await self.wizard.test(FIELDS)
        with patch('pr0tect.onboarding.time.monotonic',return_value=self.wizard.pending[1]+1):
            with self.assertRaises(Invalid):
                self.wizard.save(result['ticket'])
        await self.wizard.test(FIELDS)
        with self.assertRaises(Invalid):
            self.wizard.save('wrong')
        self.absent()

    async def test_bad_input_or_missing_approval_never_contacts_origin(self):
        with patch('pr0tect.onboarding.request') as call:
            for fields in (dict(hostname='portal.atlas.example'),dict(service='portal'),
                           dict(hostname='real.com'),dict(path='/health?value=x'),
                           dict(owner=''),dict(service='UPPER'),dict(product='RDP'),dict(tenant='other')):
                with self.assertRaises(Invalid):
                    await self.wizard.test(dict(FIELDS,**fields))
            for url in ('https://origin.com','https://a@origin.test','http://origin.test','https://billing.test'):
                with self.assertRaises(Invalid):
                    await onboarding.Wizard(self.inv,url,self.gw.tls.public_root).test(FIELDS)
            call.assert_not_called()
        self.absent()

    async def test_failed_route_untrusted_ca_and_audit_gap(self):
        with self.assertRaisesRegex(Invalid,'302'):
            await self.wizard.test(dict(FIELDS,path='/redirect'))
        with self.assertRaises(Invalid):
            await onboarding.Wizard(self.inv,self.gw.origin.geturl(),Path('absent.pem')).test(FIELDS)
        with patch('pr0tect.gateway.Gateway.record_request',return_value=False):
            with self.assertRaisesRegex(Invalid,'decision'):
                await self.wizard.test(FIELDS)
        self.absent()

    async def test_transaction_and_conflict(self):
        result = await self.wizard.test(FIELDS)
        with patch.object(self.inv,'_event',side_effect=sqlite3.OperationalError('disk full')):
            with self.assertRaises(sqlite3.OperationalError):
                self.wizard.save(result['ticket'])
        self.absent()
        other = onboarding.Wizard(self.inv,self.gw.origin.geturl(),self.gw.tls.public_root)
        first = await self.wizard.test(FIELDS)
        second = await other.test(dict(FIELDS,service='alternate'))
        other.save(second['ticket'])
        with self.assertRaises(Invalid):
            self.wizard.save(first['ticket'])
        self.absent()

    async def test_revoked_admin(self):
        proof = await self.wizard.test(FIELDS)
        with self.inv._db:
            self.inv._db.execute("UPDATE operators SET enabled=0")
        with self.assertRaises(Invalid):
            self.wizard.save(proof['ticket'])
        self.absent()

    async def test_cli_dry_run_cancel_and_save(self):
        def cli(*args):
            with self.account.open() as inv:
                flags = [x for k,v in FIELDS.items() for x in ('--'+k,v)]
                return execute(arguments(['add-service',*flags,'--upstream',self.gw.origin.geturl(),
                                          '--ca',str(self.gw.tls.public_root),*args]),inv)
        with patch('builtins.print'),patch('builtins.input',side_effect=['','SAVE']):
            self.assertFalse((await asyncio.to_thread(cli,'--test-only'))['saved'])
            self.assertFalse((await asyncio.to_thread(cli))['saved'])
            self.absent()
            result = await asyncio.to_thread(cli)
            self.assertTrue(result['saved'])
            self.assertFalse(result['listener_started'])

    async def test_dashboard_isolation_cancellation_and_restart(self):
        app = Dashboard(self.gw,disposable=True)
        await app.start(0)
        self.addAsyncCleanup(app.close)
        def post(action,body,token=app.token):
            conn = http.client.HTTPConnection('127.0.0.1',app.port,timeout=15)
            try:
                conn.request('POST','/api/service/'+action,json.dumps(body),
                             {'Origin':app.url,'Content-Type':'application/json','X-pr0tect-session':token})
                with conn.getresponse() as reply:
                    return json.loads(reply.read()) if reply.status==200 else reply.status
            finally:
                conn.close()
        self.assertEqual(await asyncio.to_thread(post,'test',FIELDS,'invalid'),403)
        self.assertEqual(await asyncio.to_thread(post,'dns',{},'invalid'),403)
        self.assertIn('error',await asyncio.to_thread(post,'dns',{'upstream':9999}))
        self.assertTrue((await asyncio.to_thread(post,'dns',{}))['passed'])
        self.assertEqual(await asyncio.to_thread(post,'mail',{},'invalid'),403)
        self.assertIn('error',await asyncio.to_thread(post,'mail',{'host':'outside.test'}))
        self.assertTrue((await asyncio.to_thread(post,'mail',{}))['passed'])
        self.assertIn('error',await asyncio.to_thread(post,'test',dict(FIELDS,upstream='https://invalid.test')))
        result = await asyncio.to_thread(post,'test',FIELDS)
        self.assertEqual(len(result['workflows']),6)
        ticket = dict(ticket=result['ticket'])
        await asyncio.to_thread(post,'cancel',ticket)
        self.assertIn('error',await asyncio.to_thread(post,'save',ticket))
        self.absent()
        result = await asyncio.to_thread(post,'test',FIELDS)
        for value in (True,1,31,'60'):
            invalid = await asyncio.to_thread(post,'save',dict(ticket=result['ticket'],seconds=value))
            self.assertIn('error',invalid)
            self.absent()
        active = await asyncio.to_thread(post,'save',dict(ticket=result['ticket'],seconds=60))
        self.assertEqual(active['services'][0]['health']['interval'],60)
        self.assertEqual(active['services'][0]['health']['state'],'healthy')
        self.assertTrue(active['services'][0]['port'])
        for command,expected in [('retest',True),('stop',False),('start',True)]:
            state = await asyncio.to_thread(post,command,dict(service='billing'))
            self.assertEqual(bool(state['services'][0]['port']),expected)
        self.assertIsNone(state['services'][0]['health'])
        self.assertIn('error',await asyncio.to_thread(post,'stop',dict(service='portal')))
        self.assertTrue(self.gw.server.is_serving())
        with patch('pr0tect.onboarding.check_route',side_effect=Invalid('mismatch')):
            stopped = await asyncio.to_thread(post,'retest',dict(service='billing'))
            self.assertFalse(stopped['services'][0]['port'])
            self.assertIn('error',stopped['services'][0])
