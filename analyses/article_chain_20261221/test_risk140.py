"""Synthetic diagnostics for the offline context stress test."""
from collections import Counter
import unittest

import risk140 as risk


def call(t, obj, status=200, before='a', after=None, method='GET', delay=0):
    return t, (str(t), before, obj, method), (after or before, status), t + delay


class RiskAudit(unittest.TestCase):
    def setUp(self):
        self.trie, _ = risk.library([[('GET', 0, 200), ('GET', 1, 200), ('POST', 0, 201)],
                                     [('GET', 0, 404), ('GET', 0, 200)]])

    def collect(self, *rows):
        return list(risk.prefixes(rows, self.trie))

    def test_current_result_is_hidden(self):
        run = self.collect(call(1, 9), call(2, 1, 400), call(3, 9, method='POST'))
        self.assertEqual(run, [('usable', True, 1), ('usable', True, 2), ('usable', False, 3)])
        self.assertEqual(self.collect(call(1, 9, 404), call(2, 9))[-1], ('usable', True, 2))
        self.assertEqual(self.collect(call(1, 9, 404), call(2, 7))[-1], ('usable', False, 2))

    def test_lineage_rotation_and_equality(self):
        for obj in (5, 6):
            run = self.collect(call(1, 5), call(2, 6, after='b'),
                               call(3, obj, method='POST', before='b'))
            self.assertEqual(run[-1], ('usable', obj == 5, 3))

    def test_mismatch_does_not_restart(self):
        run = self.collect(call(1, 0, method='POST'), call(2, 0))
        self.assertEqual(run, [('usable', False, 1), ('usable', False, 2)])

    def test_unknown_status_invalidates_suffix(self):
        run = self.collect(call(1, 9, 999), call(2, 0))
        self.assertEqual(run, [('usable', True, 1), ('incomplete', False, 0)])

    def test_unsettled_return(self):
        for delay in (1, 2):
            run = self.collect(call(1, 4, delay=delay), call(2, 0), call(5, 4))
            self.assertEqual([x[0] for x in run],
                             ['usable', 'prior_return_not_earlier', 'incomplete'])

    def test_independent_simultaneous_calls(self):
        run = self.collect(call(1, 9), call(1, 5, before='b'),
                           call(2, 5), call(2, 9, before='b'))
        self.assertTrue(all(x[1] for x in run))

    def test_censor_conflict_and_rotation_in_the_same_tick(self):
        for second in ('a', 'b'):
            first = call(1, 5, after='b')
            other = call(1, 6, before=second, after='c')
            for block in ((first, other), (other, first)):
                run = self.collect(*block, call(2, 0, before='c'))
                self.assertEqual([x[0] for x in run],
                                 ['concurrent', 'concurrent', 'incomplete'])
                self.assertFalse(any(x[1] for x in run))

    def test_imposed_vs_unsupported(self):
        counts = Counter()
        for mask in (8, 1, 63):
            risk.record(counts, 3, mask, True)
        self.assertEqual(counts['union_lost'], 1)
        self.assertEqual(counts['union_excluded'], 1)
        self.assertEqual(counts['union_ambiguous'], 2)
        self.assertEqual(counts['forced_excluded'], 3)
        risk.record(counts, 3, 8, False)
        self.assertEqual(counts['forced_right'], 1)
        self.assertEqual(counts['union_right'], 1)
        self.assertEqual(counts['matched'], 3)

    def test_ambiguity_is_not_correct_for_q0(self):
        counts = Counter()
        risk.record(counts, 0, 16, True)
        self.assertEqual(counts['union_right'], 0)
        self.assertEqual(counts['union_ambiguous'], 1)
        self.assertEqual(counts['forced_right'], 1)
