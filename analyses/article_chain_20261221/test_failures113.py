"""Paired transition checks and the boundary conditions of the retrospective audit."""
import unittest

from failures113 import available, bucket, role_cell
from score113 import gate, read, s


def sample(hits, errors=1, passed=(1, 0)):
    return dict(hits=hits, phase=[dict(wrong=errors)], passed=passed)


class TransitionGate(unittest.TestCase):
    def test_requires_an_extra_hit_without_losing_another(self):
        ref = sample([1, 3])
        self.assertFalse(gate(ref, ref, 0)['passed'])
        swap = gate(sample([1, 4, 5]), ref, 0)
        self.assertEqual((swap['gained'], swap['lost']), ([4, 5], [3]))
        self.assertFalse(swap['passed'])
        self.assertTrue(gate(sample([1, 3, 5]), ref, 0)['passed'])

    def test_safety_conditions_are_conjunctive(self):
        ref = sample([1])
        for errors, passed, alerts in ((2, (1, 1), 0), (0, (0, 0), 0), (0, (1, 1), 1)):
            with self.subTest(errors=errors, passed=passed, alerts=alerts):
                self.assertFalse(gate(sample([1, 2], errors, passed), ref, alerts)['passed'])

    def test_recorded_comparisons_against_confirm(self):
        for name, run in read('new113_result').items():
            results = run['results']
            ref = results['confirm']['total']
            for row in results.values():
                current = row['total']
                result = current['gate']
                self.assertEqual(gate(current, ref, result['extra_alarms']), result)
            self.assertEqual(results['continuity']['total']['gate']['passed'], name=='bursts113')
            self.assertEqual(results['prior']['total']['hits'], results['entry']['total']['hits'])


class Attribution(unittest.TestCase):
    def test_same_time_at_boundary(self):
        ts, qs = [0, 30, 60], [0, 3, 2]
        self.assertEqual(bucket(ts, qs, 30, 30, False), (0, 0, 30))
        self.assertEqual(bucket(ts, qs, 30, 30, True), (3, 30, 60))
        self.assertEqual(bucket(ts, qs, 31, 65, True), (2, 60, s.STOP))
        with self.assertRaises(ValueError):
            bucket(ts, qs, 0, 0, False)

    def test_delivery_is_strictly_before_cut(self):
        events = [(11, 6), (19, 9), (20, 10), (26, 22)]
        self.assertEqual(available(events, 10, 22, 10), 'later_interval')
        self.assertEqual(available(events, 10, 22, 20), 'no_arrival')
        self.assertEqual(available(events, 10, 22, 21), 'observed')
        self.assertEqual(available(events, 11, 22, 27), 'no_arrival')
        self.assertEqual(available(events, 10, 22, 27), 'observed')

    def test_wrong_role_cannot_be_inferred_from_later_arrival(self):
        rows = [(0, 3, 'agent'), (2, None, 'agent'), (3, 6, 'legit'),
                (4, 8, 'agent'), (7, 9, 'agent')]
        self.assertEqual(role_cell(rows, 1, 7, 6), 'no_direct')
        self.assertEqual(role_cell(rows, 1, 7, 8), 'only_routine')
        self.assertEqual(role_cell(rows, 1, 7, 9), 'agent_and_routine')
        self.assertEqual(role_cell(rows, 1, 4, 10), 'only_routine')
        self.assertEqual(role_cell(rows, 7, 11, 10), 'agent')
        self.assertEqual(role_cell([(2, 3, 'ambiguous')], 1, 7, 5), 'ambiguous')

    def test_all_failed_cells_are_accounted_for(self):
        base = read('new113_result')['bursts113']['results']
        for name, cells in read('attribution113_result').items():
            failed = base[name]['total']['failed']
            self.assertEqual(len(failed), len(cells))
            for profile, phase, offset, *expected in failed:
                cell = cells[f'{profile}/{phase}/{offset}']
                actual = []
                for side in ('request', 'receipt'):
                    obs = cell[side]
                    actual.extend(obs[k] for k in ('n', 'hit', 'wrong'))
                    self.assertEqual(obs['n'], sum(obs.get(k, 0) for k in ('hit', 'wrong', 'unknown', 'late')))
                    self.assertEqual(obs['need_hits'], max(0, obs['n']-obs['n']//5-obs['hit']))
                    self.assertEqual(obs['excess_wrong'], max(0, obs['wrong']-obs['n']//20))
                    for state in ('wrong', 'unknown'):
                        total = sum(v for k, v in obs.items() if k.startswith(state+'_direct_'))
                        self.assertEqual(total, obs.get(state, 0))
                self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
