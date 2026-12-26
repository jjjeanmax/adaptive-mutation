"""Small offline checks for the AgentLogs endpoint audit."""
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

if find_spec('polars') is not None:
    import polars as pl
    import endings214 as e


class FrozenEndpoints(unittest.TestCase):
    def test_denominators(self):
        source = Path(__file__).with_name('endings214.json')
        data = json.loads(source.read_text(encoding='utf-8'))
        self.assertEqual(len(data['files']), 5)
        self.assertFalse(data['independent_incident_labels'])
        self.assertFalse(data['event_availability_known'])
        x = data['evidence']
        self.assertLessEqual(x['early'], data['run_count'])
        n = x['run_completed_with_conclusion']
        self.assertLessEqual(n, x['early'])
        self.assertEqual(sum(r['len'] for r in x['status_comparison']), n)
        t = x['timing']
        self.assertEqual(sum(r['len'] for r in x['session_end_missing']), t['no_session_end'])
        for field, absent in [('start', 'no_session_end'), ('update', 'missing_either')]:
            self.assertEqual(sum(t['end_' + op + '_' + field] for op in
                                 ('before', 'equal', 'after')) + t[absent], n)
        for category in ['success_failure', 'success_cancelled']:
            self.assertLessEqual(x['same_task'][category]['opposite_pairs'],
                                 x['basic'][category]['opposite_pairs'])
            for fields in ('basic', 'same_task'):
                row = x[fields][category]
                self.assertLessEqual(2 * row['opposite_pairs'], row['rows'])


def fixture():
    # Several distinct terminal outcomes from two tasks with one shared revision.
    outcomes = ['success', 'success', 'failure', 'cancelled', 'failure', 'failure', None]
    return pl.DataFrame({
        'repo': ['a']*7, 'workflow_id': [2]*7, 'rev': ['v']*7, 'origin': ['x']*7,
        'actor': [3]*7, 'trigger': [4]*7, 'uid': [5]*7, 'kind': ['k']*7,
        'tid': [6, 6, 6, 6, 7, 7, 7], 'status': ['completed']*6+['in_progress'],
        'state': ['final']*6+['pending'], 'conclusion': outcomes,
        'assigned': [1, 1, 1, 1, 1, 3, 1], 'created_at': [2]*7,
        'run_started_at': [3]*7, 'completed_at': [None, 2, 3, 5, 6, 8, None],
        'updated_at': [7, 7, 7, 5, 4, 8, 1]
    })


@unittest.skipUnless(find_spec('polars') is not None, 'fixture analysis requires Polars')
class Endpoints(unittest.TestCase):
    def test_strict_creation_and_missing_end(self):
        z = e.analysis(fixture())
        self.assertEqual((z['early'], z['run_completed_with_conclusion']), (6, 5))
        self.assertEqual(z['session_end_missing'],
                         [dict(state='final', conclusion='success', len=1)])
        self.assertEqual(z['timing'], dict(
            total=5, no_session_end=1, end_before_start=1, end_equal_start=1,
            end_after_start=2, end_before_update=2, end_equal_update=1,
            end_after_update=1, missing_either=1))

    def test_disjoint_not_cartesian(self):
        z = e.analysis(fixture())
        self.assertEqual(z['basic']['success_failure']['opposite_pairs'], 2)
        self.assertEqual(z['same_task']['success_failure']['opposite_pairs'], 1)
        self.assertEqual(z['same_task']['success_cancelled']['opposite_pairs'], 1)
        self.assertEqual(z['same_task']['multiple']['rows'], 4)

    def test_missing_context_cannot_match(self):
        data = fixture().with_columns(pl.lit(None, dtype=pl.Int64).alias('actor'))
        z = e.analysis(data)
        self.assertEqual(z['basic']['available'], 5)
        self.assertEqual(z['same_task']['available'], 0)
        self.assertEqual(z['same_task']['mixed']['groups'], 0)
        self.assertEqual(z['same_task']['success_failure']['opposite_pairs'], 0)
