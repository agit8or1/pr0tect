"""Loopback TLS transport only. No mailbox or user credentials."""
import json
from pathlib import Path
import unittest

import test_gateway
from pr0tect.monitor import Monitor
from pr0tect.policy import literal_path, load_policy

PROFILE = Path(__file__).resolve().parents[1] / 'examples/exchange-monitor.json'


class ExchangeWeb(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_gateway.GatewayTests.asyncSetUp
    call = test_gateway.GatewayTests.call
    decisions = test_gateway.GatewayTests.decisions

    async def test_exchange_routes_and_privacy(self):
        policy = load_policy(PROFILE.read_bytes(), 'atlas')
        self.gateway.monitor = Monitor(dict(revision=1, policy=policy))
        sync = '/Microsoft-Server-ActiveSync'
        discovery = '/Autodiscover/Autodiscover.xml'
        xml = b'<Autodiscover><Request>PRIVATE</Request></Autodiscover>'
        wbxml = 'application/vnd.ms-sync.wbxml'
        for method, path, body, media, hits, gaps in [
            ('GET', '/owa/', b'', '', [], []),
            ('GET', '/owa/auth/logon.aspx', b'', '', [], []),
            ('POST', '/owa/auth.owa', b'fixture=PRIVATE', 'application/x-www-form-urlencoded', [], []),
            ('POST', discovery, xml, 'text/xml; charset=utf-8', [], []),
            ('POST', discovery.lower(), xml, 'application/xml', [], []),
            ('OPTIONS', sync, b'', '', [], []),
            ('POST', sync, b'\x00PRIVATE\xff', wbxml, [], []),
            ('POST', sync, bytes(65537), wbxml, [], ['inspection_budget']),
            ('POST', discovery, xml, 'text/plain', ['WEB-003'], []),
            ('PUT', sync, b'', '', ['WEB-001'], []),
            ('GET', '/owa/PRIVATE', b'', '', [], ['unconfigured_route']),
        ]:
            with self.subTest(method=method, path=path):
                status, _, echo = await self.call(method, path + '?DeviceId=PRIVATE', body,
                        {'Content-Type': media or 'text/plain', 'Cookie': 'test=PRIVATE'})
                self.assertEqual(status, 200)
                self.assertEqual(echo, body or b'lab response')
                row = self.decisions()[0]
                self.assertEqual(row['route'], None if 'unconfigured_route' in gaps else path)
                self.assertEqual(row['matches'], hits)
                self.assertEqual(row['gaps'], gaps)
                self.assertNotIn('PRIVATE', json.dumps(row))

    def test_no_general_extension_or_prefix(self):
        for path in ('/other.xml', '/owa/login.aspx', '/owa/auth.owa/extra', '/owa/auth.owa/',
                     '/Autodiscover/../Autodiscover.xml', '/owa/auth%2eowa', '/other.owa'):
            self.assertFalse(literal_path(path))
