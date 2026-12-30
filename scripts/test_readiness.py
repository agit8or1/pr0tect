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


class ExerciseTests(unittest.TestCase):
    def test_nonzero_step_does_not_erase_other_results(self):
        import subprocess
        from unittest.mock import patch
        from readiness import exercise, PREFLIGHT, REHEARSALS

        commands = PREFLIGHT + REHEARSALS
        def run(args, **kwargs):
            self.assertFalse(kwargs['check'])
            self.assertEqual(kwargs['cwd'], ROOT)
            self.assertEqual(kwargs['timeout'], 900)
            status = 1 if 'scripts/recovery_load.py' in args else 0
            return subprocess.CompletedProcess(args, status)

        with patch('readiness.subprocess.run', side_effect=run) as runner:
            rows = exercise()
        self.assertEqual(runner.call_count, len(commands))
        self.assertEqual([r['step'] for r in rows], [c[0] for c in commands])
        self.assertEqual([r['step'] for r in rows if r['status'] != 'passed'], ['rollback-load'])
        self.assertEqual(rows[4]['exit_code'], 1)
        self.assertEqual(rows[-1]['status'], 'passed')

    def test_preflight_failure_skips_all_runtime_steps(self):
        import subprocess
        from unittest.mock import patch
        from readiness import exercise, REHEARSALS
        with patch('readiness.subprocess.run', side_effect=[
                subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)]) as runner:
            rows = exercise()
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(len(rows), len(REHEARSALS)+2)
        self.assertTrue(all(r['status'] == 'skipped' and r['reason'] == 'preflight failed'
                            for r in rows[2:]))

    def test_timeout_does_not_start_more_fixtures(self):
        import subprocess
        from unittest.mock import patch
        from readiness import exercise
        with patch('readiness.subprocess.run', side_effect=[
                subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 0),
                subprocess.TimeoutExpired('unreported command', 900)]) as runner:
            rows = exercise()
        self.assertEqual(runner.call_count, 3)
        self.assertEqual(rows[2]['status'], 'timeout')
        self.assertNotIn('exit_code', rows[2])
        self.assertTrue(all(r['status'] == 'skipped' and 'cleanup unconfirmed' in r['reason']
                            for r in rows[3:]))

    def test_unavailable_command_does_not_log_exception(self):
        from unittest.mock import patch
        from readiness import run_step
        with patch('readiness.subprocess.run', side_effect=OSError('private fixture text')):
            row = run_step('demo', ('fixed-command',))
        self.assertEqual(row['status'], 'unavailable')
        self.assertNotIn('private fixture text', json.dumps(row))

    def test_failed_rehearsal_keeps_json_gaps_and_exit_one(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        from readiness import main
        for passing in (True, False):
            rows = [dict(step='tracking', status='passed'),
                    dict(step='rollback-load', status='passed' if passing else 'failed')]
            out, err = StringIO(), StringIO()
            with patch('sys.argv', ['readiness.py', '--exercise', '--json']), \
                    patch('readiness.exercise', return_value=rows), \
                    redirect_stdout(out), redirect_stderr(err):
                status = main()
            report = json.loads(out.getvalue())
            self.assertEqual(report['decision'], 'HOLD')
            self.assertEqual(report['exercise'], 'completed' if passing else 'failed')
            self.assertEqual(report['exercise_steps'], rows)
            self.assertEqual(report['open_items'], assess(json.loads((ROOT/'docs/roadmap.json').read_bytes()))['open_items'])
            self.assertEqual(status, 2 if passing else 1)

    def test_failure_holds_even_when_roadmap_has_no_open_items(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        from readiness import main
        out, err = StringIO(), StringIO()
        with patch('sys.argv', ['readiness.py', '--exercise', '--json']), \
                patch('readiness.exercise', return_value=[dict(step='build', status='failed')]), \
                patch('readiness.assess', return_value=dict(decision='REVIEW REQUIRED', open_items=[])), \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(), 1)
        self.assertEqual(json.loads(out.getvalue())['decision'], 'HOLD')
