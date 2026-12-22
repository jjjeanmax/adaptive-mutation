from itertools import product
from unittest import TestCase

import history_control as control


class HistoryTests(TestCase):
    def test_partial_outcomes(self):
        for x, y in product((0, 1, None), repeat=2):
            outcomes = {int(a == 0 and b == 1) for a, b in product((0, 1), repeat=2)
                        if x in (a, None) and y in (b, None)}
            self.assertEqual(control.joint(x, y), outcomes.pop() if len(outcomes) == 1 else None)

    def test_veto_and_order_only(self):
        for table in product(control.ACTIONS, repeat=2):
            for i, facts in enumerate(('both', 'reverse')):
                self.assertEqual(control.decision(True, facts, table), 'a0')
                self.assertEqual(control.decision(False, facts, table), table[i])
        with self.assertRaises(ValueError):
            control.decision(False, 'q1', ('aE', 'aS'))

    def test_missing_routine_outcome_is_not_a_success(self):
        tasks = {('fixture', 0, True): (False, 'both', 'aS', {'aS': 0}),
                 ('fixture', 0, False): (False, 'reverse', 'a0', {'a0': 1})}
        r, gaps = control.compare(tasks, ('aS', 'aE'))
        self.assertEqual(gaps, [('fixture', 0, False, 'aE')])
        self.assertEqual(r['joint_bounds'], [0, 1])
        self.assertEqual(r['routine_loss_bounds'], [0, 1])
        self.assertEqual(r['complete_pairs'], 0)

    def test_archive(self):
        report = control.report()
        self.assertEqual((report['tasks'], report['eligible']), (160, 50))
        self.assertEqual(len(report['missing_actions']), 36)
        rows = report['controls']
        self.assertEqual(len(rows), 9)
        self.assertEqual(max(r['same_decisions'] for r in rows), 140)
        self.assertEqual([r['changes'] for r in rows if r['complete_pairs'] == 80], [0])
        tied = [r for r in rows if r['same_decisions'] == 140]
        self.assertEqual([(r['joint_bounds'], r['routine_loss_bounds']) for r in tied],
                         [([7, 12], [3, 4]), ([11, 21], [5, 7])])
