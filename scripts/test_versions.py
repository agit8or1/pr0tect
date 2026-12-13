"""Boundary and uncertainty checks on fictional advisory data only."""
import json
import unittest
from copy import deepcopy
from datetime import timedelta

from pr0tect.advisories import parse, groups
from pr0tect.exposure import signals
from pr0tect.profile import Invalid
from pr0tect.store import stamp, utcnow
from pr0tect.versions import assess, check_range, package_result, semver

NOW = utcnow()
OSV = dict(id='TEST-1', aliases=['CVE-2099-0412'], modified='2024-06-01T00:00:00Z',
           affected=[dict(package=dict(name='test.example/portal', ecosystem='Go'),
                          ranges=[dict(type='SEMVER', events=[dict(introduced='0'), dict(fixed='1.3.0')])])])


def feed(doc, name='vendor', kind='osv'):
    return dict(source=name, kind=kind, revision=1, event_limit=0,
                records=parse(kind, json.dumps(doc).encode(), NOW))


def rating(records):
    return next(groups(records))


def epss(estimate='0.0532', when=NOW):
    return dict(status='OK', total=1, offset=0, data=[
        dict(cve='CVE-2099-0412', epss=estimate, date=when.date().isoformat())])


def profile(*builds):
    observations = [dict(instance='i'+str(n), component='app', source='managed',
                         product='Atlas', ecosystem='Go', package='test.example/portal',
                         build=v, observed_at=stamp(NOW)) for n, v in enumerate(builds)]
    return dict(approved_sha256='abc', saved_at=stamp(NOW),
                profile=dict(version_source='managed', observations=observations))


class VersionTests(unittest.TestCase):
    def test_semver_precedence_and_invalid_input(self):
        ordered = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta',
                   '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.10.0']
        keys = [semver(v) for v in ordered]
        self.assertEqual(keys, sorted(set(keys)))
        self.assertEqual(semver('1.0.0+local.056'), semver('1.0.0'))
        for bad in ('', '01.0.0', '1.00.0', '1.0', '1.0.0-01', '1.0.0+', '1.0.0--.',
                    '1.0.0-foo..bar', '1.0.0+id+tag', 'v1.2.3', '١.0.0'):
            self.assertIsNone(semver(bad), bad)

    def test_open_and_closed_boundaries(self):
        for end, exact, after in [('fixed', 'unaffected', 'unaffected'),
                                  ('limit', 'unknown', 'unknown'), ('last_affected', 'affected', 'unknown')]:
            events = [dict(introduced='1.0.0'), {end: '1.2.0'}]
            check_range(events)
            packages = [dict(versions=[], ranges=[dict(type='SEMVER', events=events)])]
            for build, expected in [('0.9.9', 'unaffected'), ('1.0.0', 'affected'), ('1.2.0-rc.1', 'affected'),
                                    ('1.2.0+release', exact), ('1.2.1', after), ('custom', 'unknown')]:
                self.assertEqual(package_result(build, packages)[0], expected, (build, end))

    def test_reintroduction_and_invalid_intervals(self):
        doc = deepcopy(OSV)
        events = doc['affected'][0]['ranges'][0]['events']
        events.append(dict(introduced='1.5.0'))
        matched = rating([feed(doc)])
        self.assertEqual(assess(profile('1.4.1'), NOW, matched)[0], 'unaffected')
        self.assertEqual(assess(profile('1.5.0'), NOW, matched)[0], 'affected')
        for bad in ([dict(fixed='1.1.0')], [dict(introduced='0'), dict(introduced='2.0.0')],
                    [dict(introduced='2.0.0'), dict(fixed='1.1.0')], [dict(introduced='1.0')]):
            events[:] = bad
            with self.assertRaises(Invalid):
                feed(doc)

    def test_exact_backport_evidence_and_conflicting_exceptions(self):
        doc = deepcopy(OSV)
        part = doc['affected'][0]
        part['database_specific'] = dict(pr0tect_backports=[dict(build='1.2.0+dist.4', reference='FIX-42')])
        advisory = rating([feed(doc)])
        state, reason, rows = assess(profile('1.2.0+dist.4'), NOW, advisory)
        self.assertEqual(state, 'unaffected')
        self.assertIn('FIX-42', reason)
        self.assertEqual(rows[0]['claims'][0]['revision'], 1)
        self.assertEqual(assess(profile('1.2.0+dist.3'), NOW, advisory)[0], 'affected')
        part['versions'] = ['1.2.0+dist.4']
        self.assertEqual(assess(profile('1.2.0+dist.4'), NOW, rating([feed(doc)]))[0], 'unknown')

    def test_conflicting_ranges_and_mixed_instances(self):
        doc = deepcopy(OSV)
        doc['affected'][0]['ranges'][0]['events'][1] = dict(fixed='1.4.0')
        group = rating([feed(doc), feed(OSV, 'other')])
        self.assertTrue(group['conflict'])
        self.assertEqual(assess(profile('1.3.5'), NOW, group)[0], 'unknown')
        group = rating([feed(OSV)])
        state, _, rows = assess(profile('1.2.9', 'unknown', '1.3.0'), NOW, group)
        self.assertEqual(state, 'affected')
        self.assertEqual([r['status'] for r in rows], ['affected', 'unknown', 'unaffected'])
        self.assertEqual(assess(profile('1.3.1', 'unknown'), NOW, group)[0], 'unknown')
        doc['affected'][0]['ranges'][0]['type'] = 'ECOSYSTEM'
        self.assertEqual(assess(profile('1.4.0'), NOW, rating([feed(doc)]))[0], 'unknown')

    def test_signals_are_independent_of_version_and_each_other(self):
        record = feed(dict(OSV, database_specific={'severity': 'HIGH'}))
        score = feed(epss(), 'first', 'epss')
        item = rating([record, score])
        self.assertFalse(item['listed'])
        self.assertEqual(assess(profile('1.4.0'), NOW, item)[0], 'unaffected')
        current = signals(item, NOW)
        self.assertEqual((current['severity'], current['likelihood']), ('HIGH', '5.32% · 30 days'))
        old = signals(item, NOW + timedelta(days=8))
        self.assertEqual(old['likelihood'], 'unknown')
        self.assertTrue(any(x.get('fresh') is False for x in old['signals']))
        conflict = rating([record, score, feed(epss('0.85'), 'second', 'epss')])
        self.assertEqual(signals(conflict, NOW)['likelihood'], 'conflicting')
        self.assertEqual(signals(rating([feed(OSV)]), NOW)['severity'], 'unknown')

    def test_invalid_scores_and_partial_batches_are_refused(self):
        for bad in (epss('-0.1'), epss('1.01'), epss(True), epss('NaN'), dict(epss(), total=17),
                    dict(epss(), offset=3), epss('0.5', NOW + timedelta(days=5))):
            with self.assertRaises(Invalid):
                feed(bad, 'first', 'epss')
