"""Offline network policy fixtures use documentation addresses and fictional labels."""
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from pr0tect.monitor import Monitor
from pr0tect.policy import load_policy
from pr0tect.profile import Invalid

SOURCE_POLICY = (Path(__file__).resolve().parents[1] / 'examples/source-policy.json').read_bytes()


def monitor(data=SOURCE_POLICY):
    return Monitor(dict(revision=1, policy=load_policy(data, 'atlas')))


def inspect(engine, peer, forwarded=None, path=b'/preview'):
    headers = [(b'x-forwarded-for', forwarded)] if forwarded is not None else []
    return engine.inspect(b'POST' if path == b'/publish' else b'GET', path, headers, 0, peer)


class SourceTests(unittest.TestCase):
    def test_trusted_proxy_chain_and_untrusted_forwarding(self):
        engine = monitor()
        allowed = inspect(engine, '192.0.2.10', b'198.51.100.1, 192.0.2.55, 2001:db8:10::1')
        self.assertEqual(allowed['matches'], [])
        self.assertEqual(allowed['source'], 'forwarded')
        self.assertEqual(allowed['source_snapshot'], 'synthetic-1')
        self.assertNotIn('192.0.2.', json.dumps(allowed))
        untrusted = inspect(engine, '198.51.100.55', b'192.0.2.55')
        self.assertEqual(untrusted['source'], 'peer')
        self.assertEqual(untrusted['matches'], ['SRC-001', 'SRC-002', 'SRC-003'])
        self.assertEqual(inspect(engine, '2001:db8:10::3', b'2001:db8:2::3')['matches'],
                         untrusted['matches'])

    def test_unknown_location_and_incomplete_chain_remain_visible(self):
        for bad in (b'not-an-address', b'192.0.2.10', None, b'::1%eth0', b'10.0.0.1,' * 9):
            event = inspect(monitor(), '192.0.2.10', bad)
            self.assertEqual(event['gaps'], ['unknown_source'])
            self.assertEqual(event['inspection'], 'skipped')
        gap = inspect(monitor(), '127.0.0.1')
        self.assertEqual(gap['gaps'], ['unknown_country'])
        self.assertNotIn('SRC-003', gap['matches'])
        self.assertEqual(inspect(monitor(), '2001:db8:1::8')['matches'], [])
        self.assertEqual(inspect(monitor(), '::ffff:192.0.2.56')['matches'], [])

    def test_narrower_country_prefix_wins(self):
        doc = json.loads(SOURCE_POLICY)
        doc['sources']['countries']['192.0.2.9/32'] = 'CA'
        self.assertEqual(inspect(monitor(json.dumps(doc).encode()), '192.0.2.9')['matches'], ['SRC-003'])

    def test_invalid_source_and_rate_config_rejected(self):
        for key, value in [('trusted_proxies', ['0.0.0.0/0']), ('allow', ['invalid']),
                           ('allow_countries', ['unknown']), ('reputation', ['192.0.2.1/24']),
                           ('countries', {'bad': 'US'}), ('snapshot', '')]:
            doc = json.loads(SOURCE_POLICY)
            doc['sources'][key] = value
            with self.assertRaises(Invalid):
                monitor(json.dumps(doc).encode())
        for bad in (0, True, -1, 1.5, 1000001):
            doc = json.loads(SOURCE_POLICY)
            doc['routes'][0]['rate']['burst'] = bad
            with self.assertRaises(Invalid):
                monitor(json.dumps(doc).encode())

    def test_shared_ip_burst_refill_and_service_isolation(self):
        with patch('pr0tect.sources.time.monotonic', return_value=100.0) as clock:
            engine, other = monitor(), monitor()
            shared_ip = '192.0.2.21'
            for _ in range(2):
                self.assertEqual(inspect(engine, shared_ip, path=b'/publish')['matches'], [])
            self.assertEqual(inspect(engine, shared_ip, path=b'/publish')['matches'], ['RATE-002'])
            self.assertEqual(inspect(engine, shared_ip)['matches'], [])
            self.assertEqual(inspect(engine, '192.0.2.22')['matches'], [])
            self.assertEqual(inspect(engine, shared_ip)['matches'], ['RATE-001'])
            self.assertEqual(inspect(other, shared_ip)['matches'], [])
            clock.return_value += 1
            self.assertEqual(inspect(engine, shared_ip, path=b'/publish')['matches'], [])

    def test_reviewed_reputation_replacement_and_expiry(self):
        import tempfile
        from datetime import timedelta
        from lab_support import Account, save
        from pr0tect.sources import reputation_update
        from pr0tect.store import stamp, utcnow
        with tempfile.TemporaryDirectory() as tmp, Account(Path(tmp)/'state').open() as inventory:
            save(inventory, (Path(__file__).resolve().parents[1]/'examples/atlas.json').read_bytes())
            inventory.save_policy(SOURCE_POLICY, 0, 'Approved scope')
            end = stamp(utcnow()+timedelta(hours=1))
            def update(data, approval=None):
                return reputation_update(inventory, 'portal', data, 'example', 'test fixtures', end,
                                         approve=approval, reason='Reviewed addresses')
            raw = b'# fixture\n192.0.2.55\n2001:db8:1::/48\n192.0.2.55/32\n'
            preview = update(raw)
            self.assertEqual(preview['entries'], 2)
            for bad in (b'', b'not-a-cidr', b'0.0.0.0/0', b'192.0.2.2'):
                with self.assertRaises(Invalid):
                    update(bad, preview['approve_sha256'])
            self.assertEqual(inventory.show('portal', policy=True)['revision'], 1)
            changed = update(raw, preview['approve_sha256'])
            with self.assertRaises(Invalid):
                update(raw, preview['approve_sha256'])
            engine = Monitor(changed)
            for peer in ['192.0.2.55', '2001:db8:1::5']:
                result = inspect(engine, peer)
                self.assertIn('SRC-002', result['matches'])
                self.assertEqual(len(result['reputation_sha256']), 64)
            with patch('pr0tect.store.utcnow', return_value=utcnow()+timedelta(hours=2)):
                result = inspect(engine, '192.0.2.55')
                self.assertNotIn('SRC-002', result['matches'])
                self.assertEqual(result['gaps'], ['stale_reputation'])
                self.assertEqual(result['inspection'], 'skipped')
