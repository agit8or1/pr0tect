import unittest
from preview import preview


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.rule = dict(id='a', direction='inbound', product='linksys', exclusive=True)
        self.scope = dict(complete=True, conflict=False, products=[], observed=100)

    def test_evidence(self):
        for scope in [[], [dict(self.scope, complete=False)], [dict(self.scope, conflict=True)],
                      [self.scope, dict(self.scope, products=['linksys'])]]:
            self.assertTrue(preview([self.rule], scope, 120)['a'].startswith('keep'))
        for now in (99, 1000):
            self.assertTrue(preview([self.rule], [self.scope], now)['a'].startswith('keep'))
        self.assertTrue(preview([self.rule], [self.scope], 999)['a'].startswith('dormant'))

    def test_shared(self):
        for change in (dict(direction='outbound'), dict(universal=True), dict(exclusive=False)):
            self.assertTrue(preview([dict(self.rule, **change)], [self.scope], 120)['a'].startswith('keep'))

    def test_dependencies(self):
        rules = [self.rule, dict(self.rule, id='b', requires=['a']),
                 dict(id='c', universal=True, requires=['b'])]
        self.assertEqual(preview(rules, [self.scope], 120)['a'], 'keep: dependency')
        with self.assertRaises(ValueError):
            preview(rules[1:], [self.scope], 120)
        with self.assertRaises(ValueError):
            preview(rules + rules, [], 120)

    def test_uncertain_inventory(self):
        for change in [dict(products=[None]), dict(products=['  ']), dict(conflict=None),
                       dict(observed=True), dict(observed='100'), dict(observed=-1)]:
            with self.subTest(change=change):
                self.assertTrue(preview([self.rule], [dict(self.scope, **change)], 120)['a'].startswith('keep'))
        for snapshots in [[{}], [None], [dict(complete=True, conflict=False, products=[])]]:
            self.assertTrue(preview([self.rule], snapshots, 120)['a'].startswith('keep'))

    def test_shared_inventory_is_reused(self):
        rules = [self.rule, dict(self.rule, id='b')]
        snapshots = iter([self.scope, dict(self.scope, products=[' LinkSys '])])
        self.assertEqual(preview(rules, snapshots, 120), dict(a='keep: applicable', b='keep: applicable'))
        self.assertTrue(preview(rules, iter([]), 120)['a'].startswith('keep'))

    def test_dependency_graph_checked_even_when_absent(self):
        for requires in [['missing'], 'a', [None]]:
            with self.subTest(requires=requires), self.assertRaises(ValueError):
                preview([dict(self.rule, requires=requires)], [self.scope], 120)
        rules = [dict(self.rule, requires=['b']), dict(self.rule, id='b', requires=['a'], universal=True)]
        self.assertEqual(preview(rules, [self.scope], 120)['a'], 'keep: dependency')
