"""Synthetic consistency tests for the post-seal audit only."""
from copy import deepcopy
from itertools import product
import unittest

import pair423


def execution(prefix, batches, stop=90):
    row = dict(jobs=([], []), outer=[], checked={}, stop=stop)
    if prefix == 'A':
        row['truth'] = [(0, 0, ''), (10, 1, ''), (20, 2, ''), (30, 3, ''),
                        (40, 4, ''), (50, 5, ''), (60, 0, ''), (90, 2, '')]
    for slot, roots in enumerate(([[ (10, 'R', 1) ]], batches)):
        lane = (2 - slot) if prefix == 'A' else (slot + 1)
        for gen, entries in enumerate(roots, 1):
            root = dict(calls=[], key=(lane, gen))
            row['jobs'][slot].append(root)
            for rank, (when, path, status) in enumerate(entries):
                tag = f'{prefix}{slot}-{gen}-{rank}'
                route = ('unit', 'op', path)
                root['calls'].append((tag, route, when, None, None, status, None))
                row['checked'][tag] = (route, None, None, None)
                row['outer'].append((slot, gen, rank, tag))
    # Independent registration is keyed, not positional.
    row['outer'].reverse()
    return row


def pair(left, right, stop=90):
    return {'1': execution('A', left), '0': execution('B', right, stop)}


class PairTests(unittest.TestCase):
    def test_exact_boundaries_missing_first_and_truncated_horizon(self):
        batches = [[(7, 'X', 1), (10, 'R', 1), (30, 'S', 1), (90, 'T', 1)]]
        data = pair(batches, batches)
        original = deepcopy(data)
        result = pair423.audit(data)
        self.assertEqual(original, data)
        self.assertEqual(set(result), {f'match/q{i}' for i in range(6)})
        self.assertEqual([result[f'match/q{i}']['common'] for i in range(6)], [0, 1, 0, 1, 0, 0])
        self.assertEqual(sum(r['no_request'] for r in result.values()), 4)
        self.assertEqual(sum(r['common_key_mismatch'] for r in result.values()), 0)
        self.assertTrue(all(set(r) == set(pair423.FIELDS) for r in result.values()))

    def test_previous_status_only_and_no_reset_on_new_generation(self):
        calls = [[(10, 'R', 1), (20, 'R', 1)], [(30, 'N', 1)]]
        control = [[(10, 'R', 2), (20, 'R', 1)], [(30, 'N', 1)]]
        r = pair423.audit(pair(calls, control))
        self.assertEqual(r['match/q1']['common'], 1)
        self.assertEqual(r['match/q2']['key_prefix_diff'], 1)
        lost = r['match/q3']
        self.assertEqual(lost['status_before'], 1)
        self.assertEqual(lost['break_previous_generation'], 1)
        self.assertEqual(lost['key_local_same'], 1)
        self.assertEqual(lost['common'], 0)

    def test_current_route_and_carry_forward_before_a_later_control_end(self):
        r = pair423.audit(pair([[(10, 'A', 1), (12, 'A', 1), (20, 'S', 1), (30, 'T', 1)]],
                               [[(10, 'B', 1), (12, 'A', 1), (20, 'S', 1)]]))
        self.assertEqual(r['match/q1']['route_now'], 1)
        self.assertEqual(r['match/q1']['key_route_diff'], 1)
        self.assertEqual(r['match/q2']['route_before'], 1)
        self.assertEqual(r['match/q2']['key_prefix_diff'], 1)
        self.assertEqual(r['match/q3']['route_before'], 1)
        self.assertEqual(r['match/q3']['key_no_rank'], 1)
        self.assertEqual(r['match/q3']['control_end'], 0)

    def test_exhaustion_and_no_reuse_of_empty_generation(self):
        calls = [[], [(30, 'R', 1)]]
        for ref, reason in (([[]], 'key_no_generation'), ([[], []], 'key_no_rank'),
                            ([[], [(20, 'R', 1)]], 'key_after_stop')):
            with self.subTest(reason=reason):
                r = pair423.audit(pair(calls, ref, 20))['match/q3']
                self.assertEqual((r['control_end'], r[reason]), (1, 1))

    def test_outer_does_not_change_common(self):
        # A genuine execution difference is not a forged ticket. The outer
        # diagnostic may disagree even though the entire visible prefix matches.
        data = pair([[(10, 'R', 1)], [(30, 'R', 1)]], [[(10, 'R', 1), (30, 'R', 1)]])
        r = pair423.audit(data)['match/q3']
        self.assertEqual((r['common'], r['common_key_mismatch']), (1, 1))

    def test_first_disagreement_against_independent_prefix_enumeration(self):
        left = [(x, 'R', 1) for x in (4, 10, 13, 30, 40)]
        for choices in product(range(3), repeat=len(left)):
            right = [(x, 'S' if k == 1 else 'R', 0 if k == 2 else 1)
                     for k, (x, _, _) in zip(choices, left)]
            r = pair423.audit(pair([left], [right]))
            for i, q in ((1, 1), (3, 3), (4, 4)):
                expected = left[:i] == right[:i] and left[i][1] == right[i][1]
                self.assertEqual(r[f'match/q{q}']['common'], int(expected))

    def test_reject_substitutions(self):
        batches = [[(10, 'R', 1), (11, 'R', 1)], [(30, 'R', 1)]]
        data = pair(batches, batches)
        for side, action in product(('1', '0'), ('drop', 'dup', 'neighbor', 'rank', 'generation',
                                                'key', 'ticket', 'wrong_route', 'absent', 'bool')):
            with self.subTest(side=side, action=action):
                changed = deepcopy(data)
                row = changed[side]
                outer = row['outer']
                if action == 'drop':
                    outer.pop()
                elif action == 'dup':
                    outer.append(outer[0])
                elif action in ('neighbor', 'rank', 'generation'):
                    i = {'neighbor': 3, 'rank': 1, 'generation': 0}[action]
                    a, b = outer[2], outer[i]
                    outer[2], outer[i] = (*a[:3], b[3]), (*b[:3], a[3])
                elif action == 'key':
                    row['jobs'][1][0]['key'] = (1, 2)
                elif action == 'ticket':
                    outer[0] = (*outer[0][:3], 'other')
                elif action == 'wrong_route':
                    row['checked'][outer[0][3]] = (('other',),)
                elif action == 'absent':
                    row['checked'].pop(outer[0][3])
                else:
                    outer[0] = (True, *outer[0][1:])
                with self.assertRaises(ValueError):
                    pair423.audit(changed)

    def test_replay_between_controls(self):
        row = execution('A', [[(10, 'R', 1)]])
        with self.assertRaises(ValueError):
            pair423.audit({'1': row, '0': deepcopy(row)})


if __name__ == '__main__':
    unittest.main()
