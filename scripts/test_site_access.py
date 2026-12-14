from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab_support import Account,save
from pr0tect.site_access import Broker
from pr0tect.profile import Invalid
from pr0tect.store import utcnow


class SiteIsolation(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tenants = {}
        base = json.loads((Path(__file__).resolve().parents[1]/'examples/atlas.json').read_bytes())
        for tenant in ('atlas','harbor'):
            inv = self.enterContext(Account(root/tenant,tenant).open())
            broker = Broker(inv)
            self.tenants[tenant] = broker
            for site,service in [('east','portal'),('west','billing')]:
                doc = dict(base,tenant=tenant,service=service,owner=tenant+'-private-'+site)
                save(inv,json.dumps(doc).encode())
        self.a,self.b = self.tenants.values()

    def tickets(self,broker,site='east',service='portal'):
        return (broker.grant(site,service,'tech','technician'),
                broker.grant(site,service,'bot','reviewer'))

    def test_two_customers_two_sites(self):
        scopes = [('east','portal'),('west','billing')]
        for site,service in scopes:
            a,w = self.tickets(self.a,site,service)
            b,v = self.tickets(self.b,site,service)
            with patch('pr0tect.site_access.secrets.token_hex',return_value='same-job'):
                job = self.a.queue(site,service,a)
                self.assertEqual(job,self.b.queue(site,service,b))
            for broker,tech,bot in [(self.a,b,v),(self.b,a,w)]:
                with self.assertRaises(Invalid):
                    broker.finish(site,service,bot,job)
                with self.assertRaises(Invalid):
                    broker.queue(site,service,tech)
            self.a.finish(site,service,w,job)
            self.b.finish(site,service,v,job)
            for broker,tech,other in [(self.a,a,b),(self.b,b,a)]:
                context = [site,service,tech,job]
                result = broker.export(*context)
                self.assertEqual(result['tenant'],broker.inv.tenant)
                with self.assertRaises(Invalid):
                    broker.export(site,service,other,job)
                events = [e['metadata'] for e in broker.inv.events(service)['events']
                          if e['kind'].startswith('site_')]
                self.assertEqual(len(events),5)
                self.assertTrue(all(e['site']==site for e in events))
                for value in ('private-',a.secret,b.secret,w.secret,v.secret,other.grant_id):
                    self.assertNotIn(value,json.dumps([result,events]))
            with self.assertRaises(Invalid):
                self.a.queue('west' if site=='east' else 'east',service,a)

    def test_revocation_expiry_and_revision(self):
        tech,bot = self.tickets(self.a)
        job = self.a.queue('east','portal',tech)
        with self.assertRaises(Invalid):
            self.a.grant('west','portal','tech','technician')
        with patch('pr0tect.site_access.utcnow',return_value=utcnow()+timedelta(minutes=6)):
            with self.assertRaises(Invalid):
                self.a.finish('east','portal',bot,job)
        self.a.revoke('east','portal',tech.grant_id)
        with self.assertRaises(Invalid):
            self.a.finish('east','portal',bot,job)
        new,worker = self.tickets(self.a)
        job = self.a.queue('east','portal',new)
        doc = self.a.inv.show('portal')['profile']
        save(self.a.inv,json.dumps(dict(doc,owner='new')).encode(),1)
        with self.assertRaises(Invalid):
            self.a.finish('east','portal',worker,job)

    def test_permissions_and_tamper(self):
        tech,bot = self.tickets(self.a)
        self.assertNotIn(tech.secret,repr(tech))
        for bad in (bot,replace(tech,secret=bot.secret)):
            with self.assertRaises(Invalid):
                self.a.queue('east','portal',bad)
        job = self.a.queue('east','portal',tech)
        with self.assertRaises(Invalid):
            self.a.finish('east','portal',tech,job)
        self.a.finish('east','portal',bot,job)
        with self.assertRaises(Invalid):
            self.a.finish('east','portal',bot,job)
        second,_ = self.tickets(self.a)
        for bad in (second,bot):
            with self.assertRaises(Invalid):
                self.a.export('east','portal',bad,job)
        db = self.a.inv._db
        with db:
            db.execute("UPDATE site_jobs SET result='{}'")
        with self.assertRaises(Invalid):
            self.a.export('east','portal',tech,job)
