"""Bounded indicators on synthetic requests; no external targets or traffic."""
import unittest

import h11

from pr0tect.transport import Message
from pr0tect.web_signatures import inspect


class Indicators(unittest.TestCase):
    def message(self, target=b'/', body=b'', headers=()):
        return Message(h11.Request(method=b'POST', target=target,
                                   headers=[(b'host', b'app.example.test'), *headers]), body)

    def test_target_and_form_indicators(self):
        for target, expected in (
                (b'/docs/manual', set()),
                (b'/example/%252e%252e/fixture', {'path_traversal'}),
                (b'/search?q=%3CScRiPt%3E', {'script_markup'}),
                (b'/search?q=UNION+ALL+SELECT', {'sql_union'}),
                (b'/search?q=union+membership', set())):
            with self.subTest(target=target):
                self.assertEqual(inspect(self.message(target)), (expected, False))
        msg = self.message(body=b'fixture=UNION+SELECT',
                           headers=[(b'content-type', b'application/x-www-form-urlencoded')])
        self.assertEqual(inspect(msg), ({'sql_union'}, False))

    def test_json_decoded_values_and_duplicate_names(self):
        msg = self.message(body=br'{"fixture":"\u003cscript>","fixture":"normal","nested":["UNION SELECT","../fixture"]}',
                           headers=[(b'content-type', b'application/json')])
        self.assertEqual(inspect(msg), ({'sql_union', 'script_markup', 'path_traversal'}, False))

    def test_unavailable_body_is_explicit_and_target_still_checked(self):
        for body, headers in (
                (b'bytes', []),
                (b'bytes', [(b'content-type', b'application/octet-stream')]),
                (b'bytes', [(b'content-type', b'text/plain'), (b'content-encoding', b'gzip')]),
                (b'a'*65537, [(b'content-type', b'text/plain')]),
                (b'{', [(b'content-type', b'application/json')]),
                (br'"\ud800"', [(b'content-type', b'application/json')]),
                (b'['*3000+b']'*3000, [(b'content-type', b'application/json')]),
                (b'['+b'0,'*2048+b'0]', [(b'content-type', b'application/json')])):
            self.assertEqual(inspect(self.message(b'/../fixture', body, headers)), ({'path_traversal'}, True))
        self.assertEqual(inspect(self.message(body=b'Ordinary plain text',
                                             headers=[(b'content-type', b'text/plain')])), (set(), False))
