"""Checks for project reporting, independent of any gateway implementation."""
import json
import re
import unittest
import xml.etree.ElementTree as ET

from dev_status import LABELS, ROOT, chart, measures, report, summarize, validate


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((ROOT / 'docs/roadmap.json').read_text(encoding='utf-8'))
        self.item = self.plan['phases'][0]['items'][0]

    def test_inventory(self):
        validate(self.plan)
        self.assertEqual(json.loads((ROOT / 'docs/dev-status.json').read_text(encoding='utf-8')),
                         json.loads(json.dumps(report(self.plan))))

    def test_evidence_required(self):
        self.item.update(development=25, evidence={})
        with self.assertRaisesRegex(ValueError, 'evidence'):
            validate(self.plan)

    def test_repeated_id(self):
        self.plan['phases'][0]['items'].append(self.item)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            validate(self.plan)

    def test_production_prerequisites(self):
        self.item.update(development=100, ci=True, lab=True, production=True,
                         evidence=dict(development='commit', ci='build', lab='lab', production='field'))
        with self.assertRaisesRegex(ValueError, 'pilot approval'):
            validate(self.plan)
        self.item['pilotApproved'] = True
        with self.assertRaisesRegex(ValueError, 'evidence for pilotApproved'):
            validate(self.plan)
        self.item['evidence']['pilotApproved'] = 'review'
        validate(self.plan)
        for key, value in [('ci', False), ('lab', False), ('development', 75)]:
            original = self.item[key]
            self.item[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'CI and lab'):
                validate(self.plan)
            self.item[key] = original

    def test_separate_measures(self):
        self.item.update(development=100, ci=True, lab=False, production=False, blocked=False)
        self.assertEqual(measures(self.item), (100, 50, 0, 0))
        self.item.update(lab=True)
        self.assertEqual(measures(self.item), (100, 100, 0, 0))
        self.item.update(pilotApproved=True)
        self.assertEqual(measures(self.item), (100, 100, 100, 0))
        self.item.update(production=True)
        self.assertEqual(measures(self.item), (100, 100, 100, 100))
        self.item.update(blocked=True)
        self.assertEqual(measures(self.item), (100, 100, 0, 0))
        other = dict(self.item, development=0, ci=False, lab=False, pilotApproved=False, production=False)
        self.assertEqual(summarize([self.item, other, other])['percentages'], [33, 33, 0, 0])

    def test_chart_and_summary_agree(self):
        data = report(self.plan)
        self.assertEqual(data['schemaVersion'], 2)
        self.assertEqual(len(LABELS), 4)
        for dark in (True, False):
            root = ET.fromstring(chart(data, dark))
            overall = root.find("{*}g[@id='overall']")
            self.assertEqual([e.text for e in overall.findall('{*}text')][1::2],
                             [f'{p}%' for p in data['project']['percentages']])
            for key, row in dict(data['phases'], pilot=data['pilot'], expansion=data['expansion']).items():
                section = root.find(f"{{*}}g[@id='{key}']")
                values = [e.text for e in section.findall('{*}text')]
                self.assertEqual(values[-3:], [str(row['items']), *[f'{p}%' for p in row['percentages'][:2]]])
            for key, row in data['features'].items():
                ident = 'worker-scaling' if key == 'F5-05' else key
                section = root.find(f"{{*}}g[@id='{ident}']")
                values = [e.text for e in section.findall('{*}text')]
                self.assertIn(row['name'], values)
                self.assertEqual('Blocked' in values, bool(row['blocked']))
                self.assertEqual(values[-2:], [f'{p}%' for p in row['percentages'][:2]])
            self.assertIn('Production use', root.find('{*}desc').text)

    def test_all_work_counted_once_including_unstarted_tracks(self):
        data = report(self.plan)
        items = [i for p in self.plan['phases'] for i in p['items']]
        self.assertEqual(data['project'], summarize(items))
        self.assertEqual(data['project']['items'], data['pilot']['items'] + data['futureItems'])
        self.assertEqual(data['expansion']['items'], data['futureItems'])
        self.assertEqual(data['project']['blocked'], sum(i['blocked'] for i in items))
        for p in self.plan['phases']:
            self.assertIn(p['id'], data['groups'][p['scope']])
        # An additional track contributes by item, including a new outside blocker.
        item = dict(self.item, id='F9-01', name='A & B', blocked=True, development=0, ci=False, lab=False,
                    evidence={'blocked': 'example'})
        self.plan['phases'].append(dict(id='F9', title='Mail & voice', scope='future', items=[item]))
        updated = report(self.plan)
        self.assertEqual(updated['pilot'], data['pilot'])
        self.assertEqual(updated['project'], summarize(items+[item]))
        root = ET.fromstring(chart(updated, False))
        self.assertIn('Mail & voice', root.find('{*}desc').text)
        self.assertIn('A & B', root.find('{*}desc').text)

    def test_chart_reports_open_blockers(self):
        data = report(self.plan)
        for dark in (True, False):
            for count, label in [(0, None), (1, '1 open blocker'), (2, '2 open blockers')]:
                data['project']['blocked'] = count
                root = ET.fromstring(chart(data, dark))
                flags = [e.text for e in root.findall('{*}text') if 'blocker' in e.text]
                self.assertEqual(flags, [label] if count else [])
                if count:
                    self.assertIn(label, root.find('{*}desc').text)

    def test_pool_row_is_separate_from_pilot(self):
        metrics = report(self.plan)
        baseline = metrics['pilot']
        row = next(i for p in self.plan['phases'] for i in p['items'] if i['id']=='F5-05')
        row.update(development=75,ci=True,lab=False)
        data = report(self.plan)
        self.assertEqual(data['pilot'],baseline)
        for dark in (True,False):
            root = ET.fromstring(chart(data,dark))
            section = root.find("{*}g[@id='worker-scaling']")
            self.assertEqual([e.text for e in section.findall('{*}text')][-2:],['75%','50%'])

    def test_later_work_excluded(self):
        before = report(self.plan)['pilot']
        future = next(p for p in self.plan['phases'] if p['scope'] == 'future')
        future['items'][0]['development'] = 100
        self.assertEqual(report(self.plan)['pilot'], before)

    def test_local_links(self):
        links = re.compile(r'\]\(([^)]+)\)|(?:href|src|srcset)="([^"]+)"')
        for page in ROOT.rglob('*.md'):
            if '.venv' in page.relative_to(ROOT).parts:
                continue
            for pair in links.findall(page.read_text(encoding='utf-8')):
                link = pair[0] or pair[1]
                if '://' in link or link.startswith('mailto:'):
                    continue
                path, _, anchor = link.partition('#')
                path = path.partition('?')[0]
                dest = page.parent / path if path else page
                self.assertTrue(dest.is_file(), f'{page.name} -> {link}')
                if anchor:
                    source = dest.read_text(encoding='utf-8')
                    ids = re.findall(r'<a (?:name|id)="([^"]+)"', source)
                    for title in re.findall(r'^#+ (.+)$', source, re.M):
                        ids.append(re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-'))
                    self.assertIn(anchor, ids, f'{page.name} -> {link}')

    def test_svg(self):
        for svg in (ROOT / 'docs').rglob('*.svg'):
            root = ET.parse(svg).getroot()
            self.assertIn('viewBox', root.attrib)
            self.assertIsNotNone(root.find('{http://www.w3.org/2000/svg}title'))
