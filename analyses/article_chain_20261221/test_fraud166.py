"""Only fabricated primitives. No private data, packages or archive required."""
from collections import Counter
import unittest

import fraud166 as f


class TestFraudAudit(unittest.TestCase):
    def test_bad_hash_before_interpretation(self):
        with self.assertRaises(ValueError):
            f.columns(b'not the pinned file')

    def test_time_and_vocabulary_checks(self):
        for actions, times in (('[[1]]','[1]'), ('[[1]]','[false]'),
                               ('[[1],[1]]','[0,-1]'), ('[[1]]','[0,2]'),
                               ('[[1],[1]]','[0,1.5]'), ('[[1,1]]','[0]'),
                               ('[[true]]','[0]'), ('[[2]]','[0]')):
            with self.assertRaises(ValueError):
                f.decode(actions,times,2)

    def test_omit_last_action_and_gap(self):
        before = dict(f.keys((1,2,3,4), (0,10,15,20)))
        after = dict(f.keys((1,2,3,5), (0,10,15,203)))
        self.assertEqual(before, after)
        self.assertEqual(before['last_3_with_internal_gaps'], ((1,2,3),(10,15)))
        self.assertNotIn('last_5', before)

    def test_unequal_time_can_still_share_prefix(self):
        cases = [('[[1],[2],[3],[0]]','[0,1,1,250]',0),
                 ('[[1],[2],[3],[4]]','[0,2,1,251]',1)]
        out = f.audit(cases,5)
        self.assertEqual(out['groups']['whole']['disjoint_row_pairs'],1)
        self.assertEqual(out['groups']['whole_with_gaps']['disjoint_row_pairs'],0)
        self.assertEqual(out['counts']['final_over_250ms'],1)

    def test_exclusion_ledger(self):
        cases = [('[[1]]','[0]',1), ('[[],[1]]','[0,3]',1),
                 ('[[1],[2]]','[0,',0)]
        out = f.audit(cases,3)
        self.assertEqual(out['counts']['no_prefix'],1)
        self.assertEqual(out['counts']['with_empty'],1)
        self.assertEqual(out['counts']['truncated_times'],1)
        self.assertFalse(out['groups'])
        with self.assertRaises(ValueError):
            f.audit([('[[1]]','[0',1)],3)

    def test_pairing_not_cartesian(self):
        counts = f.group_metrics(Counter(a=2,b=1), Counter(a=1,b=7), 8)
        self.assertEqual(counts['disjoint_row_pairs'],2)
        self.assertEqual(counts['confirmed_in_shared'],3)
        self.assertEqual(counts['other_in_shared'],8)
