import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from lab_support import Account,save
from pr0tect import firewall as fw
from pr0tect.__main__ import arguments,execute
from pr0tect.lab import profile,HOST,ROOT
from pr0tect.profile import Invalid
from pr0tect.store import utcnow,stamp


class Firewall(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inv = self.enterContext(Account(root/'inventory').open())
        save(self.inv,profile(HOST,8443))
        self.policy = (ROOT/'examples/source-policy.json').read_bytes()
        self.inv.save_policy(self.policy,0,'Synthetic policy')
        self.scope = self.inv,'portal'

    def test_lifecycle(self):
        for target in fw.TARGETS:
            with self.subTest(target=target):
                def make():
                    return execute(arguments(['firewall-preview','portal',target,'198.51.100.1']),self.inv)
                doc = make()
                self.assertEqual(doc['reasons'],['source_country','source_reputation'])
                self.assertNotIn('198.51.100.1',json.dumps(doc))
                self.assertFalse(doc['device_changed'])
                def act(action):
                    return execute(arguments(['firewall-review','portal',target,doc['ref'],action]),self.inv)
                self.assertEqual(act('reject')['state'],'rejected')
                with self.assertRaises(Invalid):
                    act('approve')
                doc = make()
                self.assertEqual(act('approve')['state'],'simulated')
                self.assertEqual(act('rollback')['state'],'rolled_back')
                with self.assertRaises(Invalid):
                    act('rollback')
                doc = make()
                act('approve')
                with patch('pr0tect.firewall.utcnow',return_value=fw._utc(doc['expires'])):
                    self.assertEqual(act('status')['state'],'expired')
                with self.assertRaises(Invalid):
                    act('approve')
                self.assertEqual(act('status')['state'],'expired')
        self.assertEqual(self.inv.show('portal',policy=True)['revision'],1)

    def test_scope_and_revision(self):
        doc = fw.preview(*self.scope,'opnsense','2001:db8:2::1')
        with self.assertRaises(Invalid):
            fw.transition(*self.scope,'pfsense',doc['ref'],'approve')
        self.inv.save_policy(self.policy,1,'Changed revision')
        args = *self.scope,'opnsense',doc['ref']
        with self.assertRaises(Invalid):
            fw.transition(*args,'approve')
        self.assertEqual(fw.transition(*args,'status')['state'],'invalidated')
        self.inv._db.execute("UPDATE firewall_previews SET payload='{}'")
        self.inv._db.commit()
        with self.assertRaises(Invalid):
            fw.transition(*args,'status')

    def test_hold_and_validation(self):
        for ip in ('192.0.2.5','192.0.2.10','203.0.113.10'):
            doc = fw.preview(*self.scope,'pfsense',ip)
            self.assertEqual(doc['state'],'held')
            with self.assertRaises(Invalid):
                fw.transition(*self.scope,'pfsense',doc['ref'],'approve')
        for ip,minutes in [('localhost',5),('127.0.0.1',5),('198.51.100.1',61),('::',0)]:
            with self.assertRaises(Invalid):
                fw.preview(*self.scope,'opnsense',ip,minutes)
        data = json.loads(self.policy)
        now = utcnow()
        data['sources']['feed'] = dict(source='lab',terms='Lab only',sha256='b'*64,
            imported_at=stamp(now-timedelta(hours=1)),expires=stamp(now+timedelta(minutes=1)))
        self.inv.save_policy(json.dumps(data).encode(),1,'Short snapshot')
        doc = fw.preview(*self.scope,'opnsense','198.51.100.1')
        self.assertIn('feed_window',doc['gaps'])
        self.assertEqual(doc['state'],'held')
