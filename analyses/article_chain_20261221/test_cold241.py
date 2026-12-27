"""Synthetic checks of exact collision counts and the saved passive audit."""
from itertools import product
import json
import unittest

import cold241 as c


class CollisionTests(unittest.TestCase):
    def test_vote_is_not_a_legal_mask_at_zero_error_budget(self):
        rows = [(0, 'same', 0)]*11 + [(1, 'same', 1)] + [(2, 'only1', 1)]*6
        out = c.bounds(rows + [(0, 'only0', 0)]*2)
        self.assertEqual(out['mixed'], [[11, 1]])
        self.assertEqual(out['maximum'], 19)
        self.assertEqual(out['maximum_joint_under_exclusions'], 8)
        self.assertEqual(out['maximum_by_phase_under_exclusions'][:2], [2, 6])
        self.assertFalse(out['q0_q1_feasible'])

    def test_thresholds_against_enumeration(self):
        counts = [(1, 2), (3, 1), (20, 0), (0, 18)]
        rows = [(i, i, q) for i, pair in enumerate(counts)
                for q in range(2) for _ in range(pair[q])]
        result = c.bounds(rows)
        goals = result['required'][:2]
        valid = []
        for masks in product((1, 2, 3), repeat=len(counts)):
            errors = [sum(n[q] for n, m in zip(counts, masks) if not m & (1 << q))
                      for q in range(2)]
            if all(20 * errors[q] <= result['phases'][q] for q in range(2)):
                valid.append([sum(n[q] for n, m in zip(counts, masks) if m == 1 << q)
                              for q in range(2)])
        self.assertEqual(result['maximum_joint_under_exclusions'], max(map(sum, valid)))
        self.assertEqual(result['q0_q1_feasible'],
                         any(all(x >= g for x, g in zip(pair, goals)) for pair in valid))

    def test_other_run_and_absent_phase(self):
        row = c.bounds([(0, 5, 0), (0, 5, 0), (1, 7, 0), (2, 7, 0)])
        self.assertIsNone(row['q0_q1_feasible'])
        self.assertEqual(row['without_other_run'], 2)
        self.assertEqual(row['supported_correct'], [2, 0, 0, 0, 0, 0])
        self.assertEqual(row['required'], [4, None, None, None, None, None])
        with self.assertRaises(ValueError):
            c.bounds([(0, 5, 3)])

    def test_views_invariant_to_order_opaque_labels_and_clock(self):
        first = dict(method='GET', service=2, kind=1, before='a', token='i', available=4)
        other = dict(first, before='b', token='j')
        base = c.views([first, other], first, [{}])
        changed = dict(first, before='c', token='z', available=77)
        self.assertEqual(base, c.views([other, changed], changed, [{'token': 'k'}]))
        self.assertNotEqual(base['twin_receipt'], c.views([first], first, [{}])['twin_receipt'])
        self.assertNotEqual(base['current_receipt'],
                            c.views([first, other], first, [])['current_receipt'])

    def test_published_denominators(self):
        saved = json.loads(c.DEST.read_bytes())
        self.assertEqual(saved['source'], c.LOCK)
        self.assertIsNone(saved['timely'])
        self.assertIsNone(saved['corporate'])
        for mode, data in saved['modes'].items():
            self.assertEqual(sum(data['counts'].values()), 6088)
            self.assertEqual(data['first_group_sizes'], {'1': 17, '2': 3})
            self.assertEqual(data['attempts_with_positive_room'], [2, 0, 0, 0, 0, 0])
            self.assertEqual(data['first_if_previous'], [20, 0, 0, 0, 0, 0])
            self.assertEqual(data['masks']['new_attempt']['returned_at_issue'], 21)
            self.assertEqual(data['masks']['new_attempt']['changed_if_previous'], 9)
            self.assertEqual(data['masks']['new_attempt']['unknown'], 23)
            self.assertEqual(data['by_category']['new_key_known_attempt'], [128, 0, 0, 0, 0, 0])
            self.assertEqual(data['by_category']['closed_without_receipt'], [8, 1, 0, 0, 0, 0])
            self.assertEqual(data['by_category']['expired'], [103, 17, 0, 0, 0, 0])
            for category, n in [('first_attempts', 20), ('first_positions', 23),
                                ('no_closed_key', 151), ('no_confirmation', 160)]:
                views = data[category]
                self.assertEqual(views['simultaneous']['mixed'], [[11, 1]])
                self.assertEqual(views['simultaneous']['maximum'], n-1)
                self.assertEqual(views['current_receipt']['maximum'], n)
            attempts = data['first_attempts']
            self.assertEqual(attempts['local_group']['mixed'], [[12 if mode=='clean' else 11, 5]])
            self.assertEqual(attempts['twin_receipt']['supported_correct'][:2], [11, 5])
            self.assertEqual(attempts['simultaneous']['required'][:2], [11, 6])
            self.assertFalse(attempts['simultaneous']['q0_q1_feasible'])
            self.assertTrue(data['no_closed_key']['simultaneous']['q0_q1_feasible'])
            self.assertEqual(data['first_positions']['local']['maximum'], 16)


if __name__ == '__main__':
    unittest.main()
