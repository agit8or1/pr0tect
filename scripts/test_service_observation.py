"""Fixed workflow categories and in-memory transport accounting."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pr0tect.service_checks import Observation, workflow


class ObservationTests(unittest.TestCase):
    def test_finite_labels(self):
        for method,target,expected in (
            (b'POST',b'/OWA/AUTH.OWA','sign_in'),
            (b'GET',b'/owa/logoff.owa','sign_out'),
            (b'POST',b'/Autodiscover/Autodiscover.xml','autodiscover'),
            (b'OPTIONS',b'/Microsoft-Server-ActiveSync','sync_options'),
            (b'POST',b'/Microsoft-Server-ActiveSync','sync_post'),
            (b'GET',b'/owa/healthcheck.htm',None),
            (b'GET',b'/other/owa/',None)):
            self.assertEqual(workflow(SimpleNamespace(method=method,target=target+b'?private')),expected)

    def test_expiry_freezes_live_and_closed_paths(self):
        with patch('pr0tect.service_checks.time.monotonic',return_value=1) as clock:
            o = Observation('rd','1.0','2.0','v')
            a,b = o.opened(),o.opened()
            for direction in (1,1,2,2):
                o.moved(a,direction)
            clock.return_value=302
            o.closed(a,True)
            clock.return_value=7300
            o.closed(b,False)
            self.assertIsNone(o.opened())
            report=o.snapshot()
            self.assertEqual(report['state'],'expired')
            self.assertEqual(report['transport'],dict(opened=2,active=1,closed=1,idle_timeouts=1,
                longest_seconds=7200,bidirectional=1,udp_sent=0,udp_received=0))
            clock.return_value=9000
            self.assertEqual(o.snapshot(),report)

    def test_result_groups(self):
        o = Observation('exchange','1.0','2.0','v')
        for status in [200,302,401,503,None]:
            o.response('owa',status)
        self.assertEqual(set(o.snapshot()['workflows']['owa'].values()),{1})
