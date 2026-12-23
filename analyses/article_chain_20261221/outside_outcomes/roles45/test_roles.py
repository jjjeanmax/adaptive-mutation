"""Synthetic tests plus aggregate-only regression checks."""
from fractions import Fraction
from itertools import product
import json
import unittest

import roles as r


A, B = 'i-' + '0'*17, 'i-' + '1'*17


def example(*nodes):
    return {'requestParameters': {'documentName': 'mock', 'instanceIds': list(nodes)}}


class Roles(unittest.TestCase):
    def test_equal_composition_ignores_order_repeats_result_and_label(self):
        x = r.project(example(A, B))
        y = r.project(dict(example(B, A, B), label='other', errorCode='failure'))
        self.assertEqual(x, y)
        self.assertEqual(r.grouping(x, 'complete'), r.grouping(y, 'multi'))
        self.assertIsNone(r.grouping(x, 'single'))

    def test_unavailable_fields_never_create_equality(self):
        for row in (example(), example('unknown'), example(A, 'unknown'), {}):
            self.assertIsNone(r.grouping(r.project(row), 'complete'))
        self.assertIsNone(r.grouping(r.project({}), 'document'))

    def test_partial_and_exact_keys(self):
        rows = [(r.project(example(A, B)), 0, 0), (r.project(example(B, A)), 60, 1),
                (r.project(example(A, 'unknown')), 300, 1)]
        out = r.compare(rows)
        self.assertEqual(out['complete']['cross']['pairs'], 1)
        self.assertEqual(out['complete_intersection'][1]['pairs'], 1)
        self.assertEqual(out['known_node'][1]['at_most'], [0, 1, 2])

    def test_seconds_and_same_role(self):
        rows = [(r.project(example(A)), t, k) for t, k in
                [(0, 0), (0, 1), (60, 1), (300, 1), (301, 1)]]
        a, b, c = r.compare(rows)['known_node']
        self.assertEqual([x['pairs'] for x in (a, b, c)], [0, 4, 6])
        self.assertEqual(b['at_most'], [1, 2, 3])
        self.assertEqual(b['smallest_gap_s'], 0)

    def test_presence_in_nested_fields(self):
        self.assertEqual(r.linkage(example(A)), (False, False, False))
        self.assertEqual(r.linkage({'responseElements': {'command': {'commandId': 'tmp'}},
                                    'executionStartDateTime': 'time'}), (True, True, False))

    def test_explicit_enumeration_of_decisions(self):
        # The two mixed cells have three possible answers each. Pure cells can
        # always receive their true role in the optimistic in-sample calculation.
        for pure in [(0, 0), (375, 1)]:
            feasible = []
            for guesses in product((0, 1, 2), repeat=2):
                correct, errors = list(pure), [0, 0]
                for guess, cell in zip(guesses, [(5, 1), (65, 1)]):
                    if guess != 2:
                        correct[guess] += cell[guess]
                        errors[1-guess] += cell[1-guess]
                n = (pure[0]+70, pure[1]+2)
                if all(e*20 <= t for e, t in zip(errors, n)):
                    feasible.append(min(Fraction(c, t) for c, t in zip(correct, n)))
            hist = [[5, 1, 1], [65, 1, 1]] + ([[375, 0, 1], [0, 1, 1]] if any(pure) else [])
            self.assertEqual(str(max(feasible)), r.bound(hist)['constrained']['limit'])

    def test_offline(self):
        data = json.loads(r.SAVED.read_text(encoding='utf-8'))
        bounds = r.report(data)
        for subset in ('full', 'no_error'):
            complete = bounds[subset]['complete']
            self.assertEqual(complete['disjoint_pairs'], 2)
            self.assertEqual(complete['constrained']['limit'], '2/3')
            self.assertEqual(complete['mixed_constrained']['correct'], [0, 0])
            self.assertEqual(data[subset]['complete']['cross']['pairs'], 70)
            self.assertEqual(data[subset]['known_node'][1]['pairs'], 102)
            self.assertEqual(data[subset]['complete_intersection'][1]['pairs'], 99)
        self.assertEqual(data['all_linkage'], [0, 0, 0])
        self.assertEqual(data['status_queries'], 10)
        data['full']['single']['cross']['pairs'] += 1
        with self.assertRaises(ValueError):
            r.report(data)

    def test_reject_invalid_summary(self):
        with self.assertRaises(ValueError):
            r.check_pairs(dict(pairs=1, at_most=[0, 1, 1], smallest_gap_s=61))
        with self.assertRaises(ValueError):
            r.report(dict(digest='different'))
