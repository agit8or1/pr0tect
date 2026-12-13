"""Only these offline fixtures simulate an enforcing policy. The gateway stays monitor-only."""
import unittest
from copy import deepcopy
from datetime import timedelta

from pr0tect.coverage import evaluate, scope_for
from pr0tect.profile import Invalid
from pr0tect.store import stamp, utcnow


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.now = utcnow().replace(microsecond=0)
        old = stamp(self.now - timedelta(hours=1))
        paths = [dict(scope=s, host=s + '.example', port=443, via='gateway', check='Lab path')
                 for s in ('public', 'private')]
        self.profile = dict(revision=4, saved_at=old, approved_sha256='a'*64, profile=dict(
            tenant='atlas', service='portal', listeners=paths, mode='monitor'))
        self.policy = dict(revision=5, saved_at=old, policy=dict(
            tenant='atlas', service='portal', mode='enforce', expires=stamp(self.now + timedelta(hours=1))))
        self.scope = scope_for(self.profile, self.policy, 'b'*64)
        self.checks = [dict(scope=p['scope'], host=p['host'], port=p['port'], at=stamp(self.now),
                            binding=deepcopy(self.scope['binding']), inspected=True, supported=True, passed=True)
                       for p in paths]

    def check(self, expected, observations):
        result = evaluate(self.scope, self.now, observations)
        self.assertEqual(result['status'], expected, result)
        return result

    def test_all_four_outcomes_and_alternate_paths(self):
        self.assertEqual(self.check('complete', self.checks)['passed'], 2)
        self.check('unverified', [])
        self.check('partial', self.checks[:1])
        self.scope['listeners'][1]['via'] = 'direct'
        self.check('partial', self.checks)
        self.scope['listeners'][0]['via'] = 'direct'
        self.check('unavailable', [])
        self.scope['listeners'] = []
        self.check('unverified', [])

    def test_stale_expired_failed_and_skipped(self):
        for change in [dict(at=stamp(self.now - timedelta(minutes=10))),
                       dict(at=stamp(self.now + timedelta(seconds=1))), dict(passed=False),
                       dict(inspected=False), dict(supported=False)]:
            self.check('partial', [self.checks[0], dict(self.checks[1], **change)])
        self.check('unavailable', [dict(c, supported=False) for c in self.checks])
        self.scope['expires'] = stamp(self.now)
        self.check('unverified', self.checks)
        self.scope['expires'] = stamp(self.now + timedelta(days=1))
        self.scope['mode'] = 'monitor'
        self.check('unverified', self.checks)

    def test_reject_unbound_evidence(self):
        for key in self.scope['binding']:
            wrong = deepcopy(self.checks)
            wrong[0]['binding'][key] = 'mismatch'
            with self.assertRaises(Invalid):
                evaluate(self.scope, self.now, wrong)
        for invalid in ([self.checks[0]]*2, [dict(self.checks[0], port=444)]):
            with self.assertRaises(Invalid):
                evaluate(self.scope, self.now, invalid)
        self.policy['policy']['tenant'] = 'other'
        with self.assertRaises(Invalid):
            scope_for(self.profile, self.policy, 'b'*64)
