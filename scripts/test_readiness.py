import json
import unittest
from readiness import ROOT, assess


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((ROOT/'docs/roadmap.json').read_bytes())

    def test_every_open_criterion_is_listed_once(self):
        result = assess(self.plan)
        rows = [r['id'] for r in result['open_items']]
        expected = [i['id'] for p in self.plan['phases'] for i in p['items']
                    if i['blocked'] or not i['lab'] or not i['ci'] or i['development']!=100]
        self.assertEqual(rows,expected)
        self.assertEqual(sum(c['open'] for c in result['scopes'].values()),len(rows))

    def test_full_implementation_cannot_clear_blockers(self):
        for phase in self.plan['phases']:
            for item in phase['items']:
                item.update(development=100,ci=True,lab=True,blocked=False,
                            evidence=dict(development='code',ci='test',lab='lab'))
        self.assertEqual(assess(self.plan)['decision'],'REVIEW REQUIRED')
        item.update(blocked=True)
        item['evidence']['blocked']='waiting'
        result = assess(self.plan)
        self.assertEqual(result['decision'],'HOLD')
        self.assertEqual(result['open_items'][0]['missing'],['open blocker'])

    def test_missing_scope_is_invalid(self):
        self.plan['phases'] = [p for p in self.plan['phases'] if p['scope']=='pilot']
        with self.assertRaises(ValueError):
            assess(self.plan)
