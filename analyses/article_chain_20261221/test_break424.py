"""Small synthetic timing records. No application, estimator or flight recorder."""
import json
import unittest
from itertools import product

from break424 import audit


def row(calls, waits=(), changes=(), origin=10**14, stop=100):
    # Unreadable objects stand in for every field except those in the audit.
    events = [('omitted-ticket', route, origin + start, object(), origin + end, code, object())
              for start, end, route, code in calls]
    gate = [[origin + start, object(), object(), object(), origin + end] for start, end in waits]
    return {'origin': origin, 'stop': origin + stop,
            'changes': [(origin + start, origin + end, object()) for start, end in changes],
            'jobs': [object(), [{'calls': events, 'gate': gate}]]}


D = ('omitted-site', 'GET', '/info')
C = ('omitted-site', 'GET', '/items/1')
OTHER_C = ('omitted-site', 'GET', '/items/2')


class BreakTests(unittest.TestCase):
    def test_signed_contributions_and_shifted_clocks(self):
        x = row([(6, 12, D, 200), (30, 36, C, 200)], [(1, 4), (13, 23)],
                [(27, 28)], origin=311)
        y = row([(7, 11, D, 200), (22, 32, C, 409)], [(1, 2), (13, 20)],
                [(24, 25)], origin=963541271266)
        r = audit(x, y)
        self.assertEqual((r['kind'], r['index0'], r['common']), ('status', 1, 2))
        self.assertEqual(r['previous'], ['D', 200])
        self.assertEqual(r['send_ns'], dict(elapsed=8, calls=2, wait=5, residual=1))
        self.assertEqual(r['return_ns'], dict(elapsed=4, calls=-2, wait=5, residual=1))
        self.assertTrue(r['between_send'] and r['overlap_right'])
        self.assertFalse(r['between_return'] or r['overlap_left'])
        self.assertNotIn('omitted', json.dumps(r))
        self.assertNotIn('/items', json.dumps(r))
        self.assertNotIn('963541271266', json.dumps(r))
        other = audit(y, x)
        for key in ('send_ns', 'return_ns'):
            self.assertEqual(r[key], {k: -v for k, v in other[key].items()})

    def test_route_precedes_status_even_if_coarse_operation_is_equal(self):
        a = row([(4, 10, C, 200), (15, 18, D, 200)], changes=[(10, 10)])
        b = row([(5, 11, OTHER_C, 409), (15, 18, D, 200)], changes=[(90, 92)])
        r = audit(a, b)
        self.assertEqual((r['kind'], r['index0'], r['common']), ('route', 0, 0))
        self.assertEqual(r['left']['op'], r['right']['op'])
        self.assertIsNone(r['previous'])
        self.assertTrue(r['between_return'] and r['overlap_left'])
        self.assertFalse(r['between_send'] or r['overlap_right'])

    def test_horizon_only_and_late_reply(self):
        left = row([(10, 20, C, 200), (50, 60, D, 200)], stop=50)
        right = row([(10, 20, C, 200), (50, 60, D, 200)])
        self.assertEqual(audit(left, right)['kind'], 'left_end')
        self.assertEqual(audit(right, left)['kind'], 'right_end')
        self.assertIsNone(audit(left, right)['send_ns'])
        same = audit(left, left)
        self.assertEqual((same['kind'], same['common'], same['index0']), ('equal', 1, None))
        late = row([(10, 50, C, 409)], stop=50)
        r = audit(late, right)
        self.assertEqual((r['kind'], r['common'], r['left_late']), ('status', 1, 1))
        self.assertTrue(r['left']['censored'])
        self.assertIsNone(r['return_ns'])
        self.assertIsNone(r['between_return'])
        self.assertEqual(audit(late, late)['kind'], 'equal')

    def test_new_generation_and_signed_residual_gap(self):
        a = row([(5, 15, D, 200)])
        b = row([(5, 15, D, 200)])
        a['jobs'][1].append(row([(28, 35, C, 200)])['jobs'][1][0])
        b['jobs'][1].append(row([(36, 45, D, 200)])['jobs'][1][0])
        r = audit(a, b)
        self.assertEqual(r['previous'], ['D', 200])
        self.assertEqual((r['left']['generation'], r['left']['rank']), (2, 0))
        self.assertEqual(r['send_ns'], dict(elapsed=-8, calls=0, wait=0, residual=-8))

    def test_all_operation_classes(self):
        cases = [(('registry', 'GET', '/'), 'G'), (D, 'D'), (C, 'C'),
                 (('service', 'GET', '/missing/1'), 'X'),
                 (('service', 'POST', '/session'), 'O'),
                 (('service', 'POST', '/handoff'), 'H'),
                 (('service', 'POST', '/relay'), 'J'),
                 (('service', 'GET', '/relay/1'), 'R')]
        for route, label in cases:
            r = audit(row([(0, 3, route, 0)]), row([(0, 3, route, 200)]))
            self.assertEqual((r['left']['op'], r['left']['status']), (label, 0))

    def test_enumerated_prefix_matches(self):
        left = [(i*10, i*10+3, D, 200) for i in range(4)]
        for n in range(5):
            for pattern in product(range(3), repeat=n):
                right = [(i*10, i*10+3, C if p == 1 else D, 409 if p == 2 else 200)
                         for i, p in enumerate(pattern)]
                expected = sum(left[:i] == right[:i] and left[i][2] == right[i][2] for i in range(n))
                self.assertEqual(audit(row(left), row(right))['common'], expected)

    def test_reject_double_counting(self):
        for bad in (row([(2, 6, D, 0)], [(4, 7)]), row([], [(4, 8), (6, 12)]),
                    row([(3, 10, D, 0), (9, 15, D, 0)]), row([], changes=[(13, 12)])):
            with self.assertRaises(ValueError):
                audit(bad, row([]))


if __name__ == '__main__':
    unittest.main()
